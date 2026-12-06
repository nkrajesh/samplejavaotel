import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path
import boto3


MODE_DEACTIVATE = "deactivate-stale-active"
MODE_DELETE = "delete-stale-inactive"

MODE_TO_CSV = {
    MODE_DEACTIVATE: "bucket_2_stale_active_review.csv",
    MODE_DELETE: "bucket_1_stale_inactive_delete.csv",
}


def load_approved_candidates(csv_path: Path, account_name: str) -> list[dict]:
    """Reads approved key rows from the merged CSV, filtered by account_name."""
    if not csv_path.exists():
        return []

    with csv_path.open("r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        return [
            row
            for row in reader
            if row.get("account_name") == account_name and row.get("access_key_id") not in ("", "UNKNOWN", None)
        ]


def capture_before_snapshot(iam_client, candidates: list[dict]) -> list[dict]:
    """Queries live IAM key metadata before making any changes so rollback state is preserved."""
    snapshots = []
    for item in candidates:
        username = item["username"]
        target_key_id = item["access_key_id"]
        resp = iam_client.list_access_keys(UserName=username)
        match = next(
            (k for k in resp.get("AccessKeyMetadata", []) if k["AccessKeyId"] == target_key_id),
            None,
        )
        snapshots.append(
            {
                "username": username,
                "access_key_id": target_key_id,
                "pre_status": match["Status"] if match else "NOT_FOUND",
                "create_date": match["CreateDate"].isoformat() if match else None,
            }
        )
    return snapshots


def execute_key_action(iam_client, candidate: dict, mode: str, dry_run: bool = True) -> dict:
    """Deactivates or deletes a single IAM access key (or previews in dry-run mode)."""
    username = candidate["username"]
    access_key_id = candidate["access_key_id"]

    if dry_run:
        return {
            "username": username,
            "access_key_id": access_key_id,
            "mode": mode,
            "result": "DRY_RUN_SKIPPED",
        }

    if mode == MODE_DEACTIVATE:
        iam_client.update_access_key(
            UserName=username,
            AccessKeyId=access_key_id,
            Status="Inactive",
        )
        status = "DEACTIVATED"
    elif mode == MODE_DELETE:
        iam_client.delete_access_key(
            UserName=username,
            AccessKeyId=access_key_id,
        )
        status = "DELETED"
    else:
        raise ValueError(f"Unsupported mode: {mode}")

    return {
        "username": username,
        "access_key_id": access_key_id,
        "mode": mode,
        "result": status,
    }


def archive_audit_to_s3(s3_client, bucket_name: str, account_name: str, mode: str, payload: dict) -> str:
    """Uploads the before-state snapshot and action log JSON to S3."""
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    s3_key = f"iam-key-cleanup/{account_name}/{mode}/{timestamp}.json"

    s3_client.put_object(
        Bucket=bucket_name,
        Key=s3_key,
        Body=json.dumps(payload, indent=2).encode("utf-8"),
        ContentType="application/json",
    )
    return s3_key


def run_cleanup(
    iam_client,
    s3_client,
    account_name: str,
    mode: str,
    reports_dir: Path,
    audit_bucket: str | None = None,
    dry_run: bool = True,
) -> dict:
    """Orchestrates snapshot capture, key deactivation/deletion, and optional S3 archiving."""
    csv_path = reports_dir / MODE_TO_CSV[mode]
    candidates = load_approved_candidates(csv_path, account_name)

    if not candidates:
        print(f"[{account_name}] 0 keys found in {csv_path.name}. Nothing to do.")
        return {"account_name": account_name, "mode": mode, "dry_run": dry_run, "actions": []}

    before_snapshot = capture_before_snapshot(iam_client, candidates)
    actions = [execute_key_action(iam_client, item, mode=mode, dry_run=dry_run) for item in candidates]

    audit_payload = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "account_name": account_name,
        "mode": mode,
        "dry_run": dry_run,
        "before_snapshot": before_snapshot,
        "actions": actions,
    }

    if audit_bucket:
        s3_key = archive_audit_to_s3(s3_client, audit_bucket, account_name, mode, audit_payload)
        print(f"[{account_name}] Archived audit log to s3://{audit_bucket}/{s3_key}")

    return audit_payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Execute approved IAM access key cleanup.")
    parser.add_argument("--account-name", required=True, help="Account name matching CSV rows")
    parser.add_argument("--mode", required=True, choices=[MODE_DEACTIVATE, MODE_DELETE])
    parser.add_argument("--reports-dir", type=Path, default=Path("reports"))
    parser.add_argument("--audit-bucket", default=None, help="Optional S3 bucket for audit logs")
    parser.add_argument("--dry-run", default="true", help="'true' or 'false'")
    args = parser.parse_args()

    is_dry_run = args.dry_run.strip().lower() != "false"

    iam_client = boto3.client("iam")
    s3_client = boto3.client("s3")

    summary = run_cleanup(
        iam_client=iam_client,
        s3_client=s3_client,
        account_name=args.account_name,
        mode=args.mode,
        reports_dir=args.reports_dir,
        audit_bucket=args.audit_bucket,
        dry_run=is_dry_run,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
