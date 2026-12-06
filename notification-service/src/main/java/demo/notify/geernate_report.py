import argparse
import csv
import io
import time
from datetime import datetime, timezone
from pathlib import Path
import boto3


"""
IAM Access Key Governance Classification (Service Accounts)
===========================================================

Evaluates programmatic IAM access keys (users without console passwords) against a
90-day inactivity/rotation threshold and assigns each key to one of four buckets:

- Bucket 1 (`bucket_1_stale_inactive_delete`):
    - Status: Inactive (`active == false`)
    - Age: > 90 days since last use (or since creation/last rotation if never used)
    - Action: **Recommend Delete** — Key is already disabled and stale; safe to remove permanently.

- Bucket 2 (`bucket_2_stale_active_review`):
    - Status: Active (`active == true`)
    - Age: > 90 days since last use (or since creation/last rotation if never used)
    - Action: **Recommend Review & Deactivate** — Key is still enabled but unused; requires owner
      review/approval before deactivating (`Status='Inactive'`).

- Bucket 3 (`bucket_3_active_current_use_role`):
    - Status: Active (`active == true`)
    - Age: <= 90 days since last use or rotation
    - Action: **Leave As-Is / Recommend IAM Role** — Key is actively used; leave untouched and
      recommend migrating the workload to IAM Roles / OIDC federation.

- Bucket 4 (`bucket_4_recently_inactive_monitor`):
    - Status: Inactive (`active == false`)
    - Age: <= 90 days since last use or rotation
    - Action: **Leave As-Is (Monitor)** — Recently disabled key; retain during the 90-day
      rollback window before moving to Bucket 1 for deletion.
"""

# Bucket 1: Inactive (`false`) + > 90 days since last use/rotation -> Recommend Delete
BUCKET_1_DELETE = "bucket_1_stale_inactive_delete"

# Bucket 2: Active (`true`) + > 90 days since last use/rotation -> Recommend Review / Deactivate
BUCKET_2_DEACTIVATE = "bucket_2_stale_active_review"

# Bucket 3: Active (`true`) + <= 90 days since last use/rotation -> Leave As-Is & Recommend IAM Role
BUCKET_3_ACTIVE_ROLE = "bucket_3_active_current_use_role"

# Bucket 4: Inactive (`false`) + <= 90 days since last use/rotation -> Leave As-Is (Monitor / Rollback Buffer)
BUCKET_4_RECENT_INACTIVE = "bucket_4_recently_inactive_monitor"



def parse_iso_date(date_str: str) -> datetime | None:
    """Parses AWS credential report ISO timestamps; returns None for N/A or no_information."""
    if not date_str or date_str in ("N/A", "no_information", "not_supported"):
        return None
    return datetime.fromisoformat(date_str.replace("Z", "+00:00"))


def calculate_age_days(last_used_str: str, last_rotated_str: str, now: datetime) -> int:
    """
    Returns days since last activity.
    Uses last_used_date if available; falls back to last_rotated (key creation date) if never used.
    """
    last_used = parse_iso_date(last_used_str)
    last_rotated = parse_iso_date(last_rotated_str)

    reference_date = last_used or last_rotated
    if reference_date is None:
        return 0
    return max(0, (now - reference_date).days)


def classify_key(is_active: bool, age_days: int, threshold_days: int = 90) -> str:
    """Assigns a key to one of the 4 governance buckets."""
    is_stale = age_days > threshold_days

    if not is_active and is_stale:
        return BUCKET_1_DELETE
    if is_active and is_stale:
        return BUCKET_2_DEACTIVATE
    if is_active and not is_stale:
        return BUCKET_3_ACTIVE_ROLE
    return BUCKET_4_RECENT_INACTIVE


def fetch_credential_report_rows(iam_client, max_attempts: int = 10, sleep_sec: float = 2.0) -> list[dict]:
    """Generates and downloads the IAM credential report as a list of row dicts."""
    for _ in range(max_attempts):
        resp = iam_client.generate_credential_report()
        if resp["State"] == "COMPLETE":
            break
        time.sleep(sleep_sec)
    else:
        raise TimeoutError("Timed out waiting for AWS IAM credential report to complete.")

    report = iam_client.get_credential_report()
    content = report["Content"].decode("utf-8")
    return list(csv.DictReader(io.StringIO(content)))


def get_user_access_key_ids(iam_client, username: str) -> list[str]:
    """
    Fetches actual AccessKeyIds for a user (ordered oldest to newest to align with key_1 / key_2).
    Note: The IAM credential report omits AccessKeyId, so list_access_keys fills it in.
    """
    resp = iam_client.list_access_keys(UserName=username)
    metadata = sorted(resp.get("AccessKeyMetadata", []), key=lambda k: k["CreateDate"])
    return [item["AccessKeyId"] for item in metadata]


def build_bucket_records(
    iam_client,
    account_id: str,
    account_name: str,
    threshold_days: int = 90,
    now: datetime | None = None,
) -> dict[str, list[dict]]:
    """Evaluates all service account access keys and groups them into the 4 buckets."""
    now = now or datetime.now(timezone.utc)
    buckets: dict[str, list[dict]] = {
        BUCKET_1_DELETE: [],
        BUCKET_2_DEACTIVATE: [],
        BUCKET_3_ACTIVE_ROLE: [],
        BUCKET_4_RECENT_INACTIVE: [],
    }

    rows = fetch_credential_report_rows(iam_client)

    for row in rows:
        username = row["user"]
        # Skip root account and human users with console passwords
        if username == "<root_account>" or row.get("password_enabled") == "true":
            continue

        key_ids = get_user_access_key_ids(iam_client, username)

        for slot_index in (1, 2):
            active_raw = row.get(f"access_key_{slot_index}_active", "false").lower()
            last_rotated_str = row.get(f"access_key_{slot_index}_last_rotated", "N/A")
            last_used_str = row.get(f"access_key_{slot_index}_last_used_date", "N/A")

            # Skip empty key slot if no key was ever created in slot 1 or 2
            if active_raw == "false" and last_rotated_str in ("N/A", "no_information"):
                continue

            is_active = active_raw == "true"
            age_days = calculate_age_days(last_used_str, last_rotated_str, now)
            bucket = classify_key(is_active, age_days, threshold_days)

            access_key_id = key_ids[slot_index - 1] if len(key_ids) >= slot_index else "UNKNOWN"

            buckets[bucket].append(
                {
                    "account_id": account_id,
                    "account_name": account_name,
                    "username": username,
                    "key_slot": f"access_key_{slot_index}",
                    "access_key_id": access_key_id,
                    "active": is_active,
                    "age_days": age_days,
                    "last_used_date": last_used_str,
                    "last_rotated": last_rotated_str,
                    "bucket": bucket,
                }
            )

    return buckets


def write_bucket_csvs(buckets: dict[str, list[dict]], output_dir: Path) -> None:
    """Writes one CSV file per bucket into output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "account_id",
        "account_name",
        "username",
        "key_slot",
        "access_key_id",
        "active",
        "age_days",
        "last_used_date",
        "last_rotated",
        "bucket",
    ]

    for bucket_name, records in buckets.items():
        csv_path = output_dir / f"{bucket_name}.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(records)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate 4-bucket IAM access key audit CSVs.")
    parser.add_argument("--account-id", required=True, help="AWS Account ID")
    parser.add_argument("--account-name", required=True, help="Friendly account name (e.g., dev, prod)")
    parser.add_argument("--threshold-days", type=int, default=90, help="Staleness threshold in days")
    parser.add_argument("--output-dir", type=Path, default=Path("reports"), help="Output directory for CSVs")
    args = parser.parse_args()

    iam_client = boto3.client("iam")
    buckets = build_bucket_records(
        iam_client=iam_client,
        account_id=args.account_id,
        account_name=args.account_name,
        threshold_days=args.threshold_days,
    )
    write_bucket_csvs(buckets, args.output_dir)

    for name, items in buckets.items():
        print(f"{name}: {len(items)} keys")


if __name__ == "__main__":
    main()
