import argparse
import csv
import io
import time
from datetime import datetime, timezone
from pathlib import Path
import boto3


def classify_key(is_active: bool, age_days: int, threshold: int = 90) -> str:
    stale = age_days > threshold
    if not is_active and stale:
        return "bucket_1_delete"
    if is_active and stale:
        return "bucket_2_deactivate"
    if is_active and not stale:
        return "bucket_3_use_role"
    return "bucket_4_recent_inactive"


def parse_age_days(last_used: str, last_rotated: str, now: datetime) -> int:
    for raw in (last_used, last_rotated):
        if raw and raw not in ("N/A", "no_information", "not_supported"):
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return max(0, (now - dt).days)
    return 0


def generate_report(iam, account_id: str, account_name: str, out_dir: Path, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    while iam.generate_credential_report()["State"] != "COMPLETE":
        time.sleep(1)

    rows = csv.DictReader(io.StringIO(iam.get_credential_report()["Content"].decode("utf-8")))
    buckets = {b: [] for b in ("bucket_1_delete", "bucket_2_deactivate", "bucket_3_use_role", "bucket_4_recent_inactive")}

    for row in rows:
        user = row["user"]
        if user == "<root_account>" or row.get("password_enabled") == "true":
            continue

        keys = sorted(iam.list_access_keys(UserName=user).get("AccessKeyMetadata", []), key=lambda k: k["CreateDate"])
        for idx in (1, 2):
            active_str = row.get(f"access_key_{idx}_active", "false").lower()
            rotated = row.get(f"access_key_{idx}_last_rotated", "N/A")
            if active_str == "false" and rotated in ("N/A", "no_information"):
                continue

            age = parse_age_days(row.get(f"access_key_{idx}_last_used_date", "N/A"), rotated, now)
            bucket = classify_key(active_str == "true", age)
            key_id = keys[idx - 1]["AccessKeyId"] if len(keys) >= idx else "UNKNOWN"
            buckets[bucket].append(
                {"account_id": account_id, "account_name": account_name, "username": user, "access_key_id": key_id, "age_days": age}
            )

    out_dir.mkdir(parents=True, exist_ok=True)
    for name, items in buckets.items():
        with (out_dir / f"{name}.csv").open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["account_id", "account_name", "username", "access_key_id", "age_days"])
            writer.writeheader()
            writer.writerows(items)
    return buckets


def run_cleanup(iam, account_name: str, csv_path: Path, action: str, dry_run: bool = True) -> list[str]:
    if not csv_path.exists():
        return []

    processed = []
    with csv_path.open("r", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("account_name") != account_name:
                continue
            user, key_id = row["username"], row["access_key_id"]
            if not dry_run:
                if action == "deactivate":
                    iam.update_access_key(UserName=user, AccessKeyId=key_id, Status="Inactive")
                elif action == "delete":
                    iam.delete_access_key(UserName=user, AccessKeyId=key_id)
            processed.append(f"{'DRY_RUN' if dry_run else action.upper()}: {user} ({key_id})")
    return processed


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["report", "cleanup"])
    parser.add_argument("--account-id", default="")
    parser.add_argument("--account-name", required=True)
    parser.add_argument("--dir", type=Path, default=Path("reports"))
    parser.add_argument("--action", choices=["deactivate", "delete"], default="deactivate")
    parser.add_argument("--dry-run", default="true")
    args = parser.parse_args()

    iam_client = boto3.client("iam")
    if args.command == "report":
        res = generate_report(iam_client, args.account_id, args.account_name, args.dir)
        print({k: len(v) for k, v in res.items()})
    else:
        csv_file = args.dir / ("bucket_2_deactivate.csv" if args.action == "deactivate" else "bucket_1_delete.csv")
        logs = run_cleanup(iam_client, args.account_name, csv_file, args.action, args.dry_run.lower() != "false")
        print("\n".join(logs) or "Nothing to do.")
