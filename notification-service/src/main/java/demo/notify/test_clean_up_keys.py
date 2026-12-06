import csv
import json
from datetime import datetime, timedelta, timezone
import boto3
import pytest
from moto import mock_aws

from generate_key_report import (
    BUCKET_2_DEACTIVATE,
    build_bucket_records,
    write_bucket_csvs,
)
from cleanup_keys import (
    MODE_DEACTIVATE,
    MODE_DELETE,
    run_cleanup,
)


@pytest.fixture
def aws_env():
    """Spins up an in-memory AWS account with IAM service users and an S3 audit bucket."""
    with mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="my-iam-audit-bucket")

        # Create a service account (no login profile / console password) with 1 active key
        iam.create_user(UserName="svc-legacy-app")
        key_resp = iam.create_access_key(UserName="svc-legacy-app")
        key_id = key_resp["AccessKey"]["AccessKeyId"]

        yield iam, s3, "svc-legacy-app", key_id


def test_end_to_end_report_then_deactivate_with_moto(aws_env, tmp_path):
    iam, s3, username, key_id = aws_env

    # 1. Generate report pretending 'now' is 120 days in the future so the key is > 90 days old
    future_now = datetime.now(timezone.utc) + timedelta(days=120)
    buckets = build_bucket_records(
        iam_client=iam,
        account_id="111111111111",
        account_name="dev",
        threshold_days=90,
        now=future_now,
    )

    assert len(buckets[BUCKET_2_DEACTIVATE]) == 1
    assert buckets[BUCKET_2_DEACTIVATE][0]["access_key_id"] == key_id

    write_bucket_csvs(buckets, tmp_path)

    # 2. Dry-run cleanup: key must remain Active in IAM
    dry_summary = run_cleanup(
        iam_client=iam,
        s3_client=s3,
        account_name="dev",
        mode=MODE_DEACTIVATE,
        reports_dir=tmp_path,
        audit_bucket="my-iam-audit-bucket",
        dry_run=True,
    )
    assert dry_summary["actions"][0]["result"] == "DRY_RUN_SKIPPED"
    keys_after_dry = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
    assert keys_after_dry[0]["Status"] == "Active"

    # 3. Live cleanup: key becomes Inactive and S3 audit log is written
    live_summary = run_cleanup(
        iam_client=iam,
        s3_client=s3,
        account_name="dev",
        mode=MODE_DEACTIVATE,
        reports_dir=tmp_path,
        audit_bucket="my-iam-audit-bucket",
        dry_run=False,
    )
    assert live_summary["actions"][0]["result"] == "DEACTIVATED"
    keys_after_live = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
    assert keys_after_live[0]["Status"] == "Inactive"

    # Verify S3 received both dry-run and live audit JSONs
    s3_objects = s3.list_objects_v2(Bucket="my-iam-audit-bucket").get("Contents", [])
    assert len(s3_objects) == 2


def test_delete_stale_inactive_key(aws_env, tmp_path):
    iam, s3, username, key_id = aws_env

    # Pre-deactivate the key
    iam.update_access_key(UserName=username, AccessKeyId=key_id, Status="Inactive")

    # Write a minimal approved Bucket 1 CSV
    csv_file = tmp_path / "bucket_1_stale_inactive_delete.csv"
    with csv_file.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["account_name", "username", "access_key_id"])
        writer.writeheader()
        writer.writerow({"account_name": "dev", "username": username, "access_key_id": key_id})

    run_cleanup(
        iam_client=iam,
        s3_client=s3,
        account_name="dev",
        mode=MODE_DELETE,
        reports_dir=tmp_path,
        dry_run=False,
    )

    remaining_keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
    assert remaining_keys == []
