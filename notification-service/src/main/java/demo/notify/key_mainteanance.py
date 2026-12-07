import csv
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

BUCKET_1_DELETE = "bucket_1_stale_inactive_delete"
BUCKET_2_DEACTIVATE = "bucket_2_stale_active_review"
BUCKET_3_ACTIVE_ROLE = "bucket_3_active_current_use_role"
BUCKET_4_RECENT_INACTIVE = "bucket_4_recently_inactive_monitor"

MODE_DEACTIVATE = "deactivate-stale-active"
MODE_DELETE = "delete-stale-inactive"

MODE_TO_CSV = {
    MODE_DEACTIVATE: "bucket_2_stale_active_review.csv",
    MODE_DELETE: "bucket_1_stale_inactive_delete.csv",
}


def parse_iso_date(date_str: str) -> datetime | None:
    if not date_str or date_str in ("N/A", "no_information", "not_supported"):
        return None
    return datetime.fromisoformat(date_str.replace("Z", "+00:00"))


def calculate_age_days(last_used_str: str, last_rotated_str: str, now: datetime) -> int:
    ref = parse_iso_date(last_used_str) or parse_iso_date(last_rotated_str)
    if ref is None:
        return 0
    return max(0, (now - ref).days)


def classify_key(is_active: bool, age_days: int, threshold_days: int = 90) -> str:
    is_stale = age_days > threshold_days
    if not is_active and is_stale:
        return BUCKET_1_DELETE
    if is_active and is_stale:
        return BUCKET_2_DEACTIVATE
    if is_active and not is_stale:
        return BUCKET_3_ACTIVE_ROLE
    return BUCKET_4_RECENT_INACTIVE


def read_local_csv_rows(csv_path: Path) -> list[dict]:
    with csv_path.open("r", newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def build_bucket_records(
    rows: list[dict],
    account_id: str,
    account_name: str,
    key_id_lookup: Callable[[str], list[str]] | None = None,
    threshold_days: int = 90,
    now: datetime | None = None,
) -> dict[str, list[dict]]:
    """Pure domain classification over credential report rows; key_id_lookup is injected."""
    now = now or datetime.now(timezone.utc)
    buckets: dict[str, list[dict]] = {
        BUCKET_1_DELETE: [],
        BUCKET_2_DEACTIVATE: [],
        BUCKET_3_ACTIVE_ROLE: [],
        BUCKET_4_RECENT_INACTIVE: [],
    }

    for row in rows:
        username = row["user"]
        if username == "<root_account>" or row.get("password_enabled") == "true":
            continue

        key_ids = key_id_lookup(username) if key_id_lookup else []

        for slot_index in (1, 2):
            active_raw = row.get(f"access_key_{slot_index}_active", "false").lower()
            last_rotated_str = row.get(f"access_key_{slot_index}_last_rotated", "N/A")
            last_used_str = row.get(f"access_key_{slot_index}_last_used_date", "N/A")

            if active_raw == "false" and last_rotated_str in ("N/A", "no_information"):
                continue

            is_active = active_raw == "true"
            age_days = calculate_age_days(last_used_str, last_rotated_str, now)
            bucket = classify_key(is_active, age_days, threshold_days)

            access_key_id = (
                key_ids[slot_index - 1]
                if len(key_ids) >= slot_index
                else ("OFFLINE_NO_AWS" if key_id_lookup is None else "UNKNOWN")
            )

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
        with (output_dir / f"{bucket_name}.csv").open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(records)


def filter_approved_candidates(csv_path: Path, account_name: str) -> list[dict]:
    if not csv_path.exists():
        return []
    return [
        row
        for row in read_local_csv_rows(csv_path)
        if row.get("account_name") == account_name
        and row.get("access_key_id") not in ("", "UNKNOWN", "OFFLINE_NO_AWS", None)
    ]
