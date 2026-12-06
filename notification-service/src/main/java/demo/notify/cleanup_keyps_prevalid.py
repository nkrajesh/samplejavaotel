import argparse
import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path
import boto3


MODE_DEACTIVATE = "deactivate-stale-active"
MODE_DELETE = "delete-stale-inactive"

MODE_TO_CSV = {
    MODE_DEACTIVATE: "bucket_2_stale_active_review.csv",
    MODE_DELETE: "bucket_1_stale_inactive_delete.csv",
}

REQUIRED_COLUMNS = {"account_id", "account_name", "username", "access_key_id"}
KEY_ID_PATTERN = re.compile(r"^AKIA[A-Z0-9]{16}$")


def load_approved_candidates(csv_path: Path, account_name: str) -> list[dict]:
    """Loads and validates CSV structure for the target account."""
    if not csv_path.exists():
        return []

    with csv_path.open("r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or not REQUIRED_COLUMNS.issubset(set(reader.fieldnames)):
            raise ValueError(f"CSV {csv_path} missing required columns: {REQUIRED_COLUMNS}")
        return [row for row in reader if row.get("account_name") == account_name]


def pre_validate(
    sts_client,
    iam_client,
    candidates: list[dict],
    mode: str,
) -> list[dict]:
    """
    1. Verifies AWS session Account ID matches CSV rows.
    2. Validates AccessKeyId format.
    3. Captures live pre-state metadata and verifies expected starting status.
    Raises ValueError on any mismatch before any write occurs.
    """
    live_account_id = sts_client.get_caller_identity()["Account"]
    backup_records = []
    errors = []

    for row in candidates:
        username = row["username"].strip()
        key_id = row["access_key_id"].strip()
        expected_account = row["account_id"].strip()

        if expected_account != live_account_id:
            errors.append(f"Account mismatch for {key_id}: CSV={expected_account}, AWS={live_account_id}")
            continue

        if not KEY_ID_PATTERN.match(key_id):
            errors.append(f"Invalid AccessKeyId format for user {username}: '{key_id}'")
            continue

        keys = iam_client.list_access_keys(UserName=username).get("AccessKeyMetadata", [])
        match = next((k for k in keys if k["AccessKeyId"] == key_id), None)

        if not match:
            errors.append(f"Key {key_id} not found under user {username} in AWS")
            continue

        current_status = match["Status"]
        if mode == MODE_DEACTIVATE and current_status != "Active":
            errors.append(f"Expected {key_id} to be Active before deactivation, found {current_status}")
        elif mode == MODE_DELETE and current_status != "Inactive":
            errors.append(f"Expected {key_id} to be Inactive before deletion, found {current_status}")

        last_used_resp = iam_client.get_access_key_last_used(AccessKeyId=key_id).get("AccessKeyLastUsed", {})
        backup_records.append(
            {
                "account_id": live_account_id,
                "username": username,
                "access_key_id": key_id,
                "pre_status": current_status,
                "create_date": match["CreateDate"].isoformat(),
                "last_used_date": (
                    last_used_resp["LastUsedDate"].isoformat()
                    if "LastUsedDate" in last_used_resp
                    else "N/A"
                ),
                "last_used_service": last_used_resp.get("ServiceName", "N/A"),
            }
        )

    if errors:
        raise ValueError("Pre-validation failed:\n - " + "\n - ".join(errors))

    return backup_records


def write_s3_json(s3_client, bucket: str, key: str, data: dict) -> str:
    s3_client.put_object(
        Bucket=bucket,
        Key=key,
        Body=json.dumps(data, indent=2).encode("utf-8"),
        ContentType="application/json",
    )
    return f"s3://{bucket}/{key}"


def execute_actions(iam_client, candidates: list[dict], mode: str, dry_run: bool) -> list[dict]:
    results = []
    for row in candidates:
        username = row["username"].strip()
        key_id = row["access_key_id"].strip()

        if dry_run:
            results.append({"username": username, "access_key_id": key_id, "action": "DRY_RUN"})
            continue

        if mode == MODE_DEACTIVATE:
            iam_client.update_access_key(UserName=username, AccessKeyId=key_id, Status="Inactive")
            results.append({"username": username, "access_key_id": key_id, "action": "DEACTIVATED"})
        elif mode == MODE_DELETE:
            iam_client.delete_access_key(UserName=username, AccessKeyId=key_id)
            results.append({"username": username, "access_key_id": key_id, "action": "DELETED"})

    return results


def post_validate(iam_client, candidates: list[dict], mode: str, dry_run: bool) -> list[dict]:
    """Re-queries live IAM after execution to confirm every key reached its expected state."""
    if dry_run:
        return [{"access_key_id": r["access_key_id"], "verified": "SKIPPED_DRY_RUN"} for r in candidates]

    verifications = []
    failures = []

    for row in candidates:
        username = row["username"].strip()
        key_id = row["access_key_id"].strip()
        keys = iam_client.list_access_keys(UserName=username).get("AccessKeyMetadata", [])
        match = next((k for k in keys if k["AccessKeyId"] == key_id), None)

        if mode == MODE_DEACTIVATE:
            ok = match is not None and match["Status"] == "Inactive"
            actual = match["Status"] if match else "MISSING"
        else:
            ok = match is None
            actual = "DELETED" if ok else match["Status"]

        verifications.append({"username": username, "access_key_id": key_id, "verified": ok, "actual_state": actual})
        if not ok:
            failures.append(f"Post-validation failed for {key_id} ({username}): actual_state={actual}")

    if failures:
        raise RuntimeError("Post-validation failed:\n - " + "\n - ".join(failures))

    return verifications


def run_cleanup(
    sts_client,
    iam_client,
    s3_client,
    account_name: str,
    mode: str,
    reports_dir: Path,
    audit_bucket: str | None = None,
    dry_run: bool = True,
) -> dict:
    csv_path = reports_dir / MODE_TO_CSV[mode]
    candidates = load_approved_candidates(csv_path, account_name)

    if not candidates:
        print(f"[{account_name}] 0 keys in {csv_path.name}. Skipping.")
        return {"account_name": account_name, "status": "NO_OP", "count": 0}

    run_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    # 1. PRE-VALIDATION
    backup_records = pre_validate(sts_client, iam_client, candidates, mode)

    # 2. BACKUP BEFORE EXECUTION
    backup_uri = None
    if audit_bucket:
        backup_uri = write_s3_json(
            s3_client,
            audit_bucket,
            f"iam-key-cleanup/backups/{account_name}/{mode}/{run_ts}_before.json",
            {"timestamp_utc": run_ts, "account_name": account_name, "mode": mode, "backup": backup_records},
        )

    # 3. EXECUTE (OR DRY-RUN)
    actions = execute_actions(iam_client, candidates, mode, dry_run)

    # 4. POST-VALIDATION
    verifications = post_validate(iam_client, candidates, mode, dry_run)

    summary = {
        "timestamp_utc": run_ts,
        "account_name": account_name,
        "mode": mode,
        "dry_run": dry_run,
        "backup_uri": backup_uri,
        "actions": actions,
        "post_validation": verifications,
    }

    if audit_bucket:
        summary["audit_uri"] = write_s3_json(
            s3_client,
            audit_bucket,
            f"iam-key-cleanup/audit/{account_name}/{mode}/{run_ts}_result.json",
            summary,
        )

    return summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--account-name", required=True)
    parser.add_argument("--mode", required=True, choices=[MODE_DEACTIVATE, MODE_DELETE])
    parser.add_argument("--reports-dir", type=Path, default=Path("reports"))
    parser.add_argument("--audit-bucket", default=None)
    parser.add_argument("--dry-run", default="true")
    args = parser.parse_args()

    is_dry_run = args.dry_run.strip().lower() != "false"
    summary = run_cleanup(
        sts_client=boto3.client("sts"),
        iam_client=boto3.client("iam"),
        s3_client=boto3.client("s3"),
        account_name=args.account_name,
        mode=args.mode,
        reports_dir=args.reports_dir,
        audit_bucket=args.audit_bucket,
        dry_run=is_dry_run,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
