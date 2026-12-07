import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import aws_iam_gateway as gateway
import key_governance as domain


def run_report(
    account_id: str,
    account_name: str,
    output_dir: Path,
    cred_report: Path | None = None,
    threshold_days: int = 90,
) -> dict:
    if cred_report is not None:
        rows = domain.read_local_csv_rows(cred_report)
        key_lookup = None
    else:
        iam_client, _ = gateway.create_clients()
        rows = gateway.fetch_credential_report_rows(iam_client)
        key_lookup = lambda user: gateway.list_user_access_key_ids(iam_client, user)

    buckets = domain.build_bucket_records(
        rows=rows,
        account_id=account_id,
        account_name=account_name,
        key_id_lookup=key_lookup,
        threshold_days=threshold_days,
    )
    domain.write_bucket_csvs(buckets, output_dir)
    return buckets


def run_cleanup(
    account_name: str,
    mode: str,
    reports_dir: Path,
    audit_bucket: str | None = None,
    dry_run: bool = True,
) -> dict:
    csv_path = reports_dir / domain.MODE_TO_CSV[mode]
    candidates = domain.filter_approved_candidates(csv_path, account_name)

    if not candidates:
        return {"account_name": account_name, "mode": mode, "dry_run": dry_run, "actions": []}

    iam_client, s3_client = gateway.create_clients()
    actions = []

    for item in candidates:
        user, key_id = item["username"], item["access_key_id"]
        if dry_run:
            status = "DRY_RUN_SKIPPED"
        elif mode == domain.MODE_DEACTIVATE:
            gateway.deactivate_access_key(iam_client, user, key_id)
            status = "DEACTIVATED"
        else:
            gateway.delete_access_key(iam_client, user, key_id)
            status = "DELETED"
        actions.append({"username": user, "access_key_id": key_id, "result": status})

    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "account_name": account_name,
        "mode": mode,
        "dry_run": dry_run,
        "actions": actions,
    }

    if audit_bucket:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        summary["s3_uri"] = gateway.upload_json_to_s3(
            s3_client, audit_bucket, f"iam-key-cleanup/{account_name}/{mode}/{ts}.json", summary
        )

    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="IAM Key Governance CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    rep = sub.add_parser("report")
    rep.add_argument("--account_id", required=True)
    rep.add_argument("--account_name", required=True)
    rep.add_argument("--output_dir", type=Path, default=Path("reports"))
    rep.add_argument("--cred_report", type=Path, default=None)
    rep.add_argument("--threshold_days", type=int, default=90)

    cln = sub.add_parser("cleanup")
    cln.add_argument("--account_name", required=True)
    cln.add_argument("--mode", required=True, choices=[domain.MODE_DEACTIVATE, domain.MODE_DELETE])
    cln.add_argument("--reports_dir", type=Path, default=Path("reports"))
    cln.add_argument("--audit_bucket", default=None)
    cln.add_argument("--dry_run", default="true")

    args = parser.parse_args()
    if args.command == "report":
        res = run_report(args.account_id, args.account_name, args.output_dir, args.cred_report, args.threshold_days)
        print({k: len(v) for k, v in res.items()})
    else:
        res = run_cleanup(
            args.account_name, args.mode, args.reports_dir, args.audit_bucket, args.dry_run.lower() != "false"
        )
        print(json.dumps(res, indent=2))
