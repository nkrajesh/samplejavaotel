import csv
import json
from pathlib import Path
from unittest.mock import MagicMock
import boto3
import pytest
from moto import mock_aws

from cleanup_keys import (
    MODE_DEACTIVATE,
    MODE_DELETE,
    post_validate,
    run_cleanup,
)


def write_csv(path: Path, rows: list[dict]) -> None:
    fieldnames = ["account_id", "account_name", "username", "access_key_id"]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


@pytest.fixture
def aws_clients():
    """Provides mocked STS, IAM, and S3 clients with a seeded service user and audit bucket."""
    with mock_aws():
        sts = boto3.client("sts", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")

        account_id = sts.get_caller_identity()["Account"]
        s3.create_bucket(Bucket="audit-bucket")

        iam.create_user(UserName="svc-orders")
        key_id = iam.create_access_key(UserName="svc-orders")["AccessKey"]["AccessKeyId"]

        yield sts, iam, s3, account_id, "svc-orders", key_id


def test_pre_validation_aborts_on_account_id_mismatch(aws_clients, tmp_path):
    sts, iam, s3, _real_account_id, username, key_id = aws_clients

    # CSV claims a different AWS account ID -> must abort BEFORE touching IAM or S3
    write_csv(
        tmp_path / "bucket_2_stale_active_review.csv",
        [{"account_id": "999999999999", "account_name": "dev", "username": username, "access_key_id": key_id}],
    )

    with pytest.raises(ValueError, match="Account mismatch"):
        run_cleanup(sts, iam, s3, "dev", MODE_DEACTIVATE, tmp_path, audit_bucket="audit-bucket", dry_run=False)

    # Confirm key is still Active and zero backup files were written
    keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
    assert keys[0]["Status"] == "Active"
    assert s3.list_objects_v2(Bucket="audit-bucket").get("Contents") is None


def test_pre_validation_aborts_when_deleting_still_active_key(aws_clients, tmp_path):
    sts, iam, s3, account_id, username, key_id = aws_clients

    # Key is still Active, so delete-stale-inactive must refuse to run
    write_csv(
        tmp_path / "bucket_1_stale_inactive_delete.csv",
        [{"account_id": account_id, "account_name": "dev", "username": username, "access_key_id": key_id}],
    )

    with pytest.raises(ValueError, match="Expected .* to be Inactive before deletion"):
        run_cleanup(sts, iam, s3, "dev", MODE_DELETE, tmp_path, audit_bucket="audit-bucket", dry_run=False)

    keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
    assert len(keys) == 1


def test_full_loop_backup_deactivate_and_post_validation(aws_clients, tmp_path):
    sts, iam, s3, account_id, username, key_id = aws_clients

    write_csv(
        tmp_path / "bucket_2_stale_active_review.csv",
        [{"account_id": account_id, "account_name": "dev", "username": username, "access_key_id": key_id}],
    )

    summary = run_cleanup(
        sts, iam, s3, "dev", MODE_DEACTIVATE, tmp_path, audit_bucket="audit-bucket", dry_run=False
    )

    # 1. Post-validation passed
    assert summary["post_validation"] == [
        {"username": username, "access_key_id": key_id, "verified": True, "actual_state": "Inactive"}
    ]

    # 2. Both backup (_before.json) and audit (_result.json) exist in S3
    objects = s3.list_objects_v2(Bucket="audit-bucket")["Contents"]
    s3_keys = [obj["Key"] for obj in objects]
    before_key = next(k for k in s3_keys if k.endswith("_before.json"))
    result_key = next(k for k in s3_keys if k.endswith("_result.json"))

    # 3. Verify the S3 backup captured pre_status == "Active" before deactivation
    backup_body = json.loads(s3.get_object(Bucket="audit-bucket", Key=before_key)["Body"].read())
    assert backup_body["backup"][0]["pre_status"] == "Active"
    assert backup_body["backup"][0]["access_key_id"] == key_id
    assert result_key.endswith("_result.json")


def test_post_validation_raises_if_aws_state_did_not_change():
    """Unit test using MagicMock to verify post_validate catches a silent AWS failure."""
    mock_iam = MagicMock()
    # Simulate AWS still reporting 'Active' even after update_access_key was called
    mock_iam.list_access_keys.return_value = {
        "AccessKeyMetadata": [{"AccessKeyId": "AKIA1234567890ABCDEF", "Status": "Active"}]
    }

    candidates = [{"username": "svc-orders", "access_key_id": "AKIA1234567890ABCDEF"}]

    with pytest.raises(RuntimeError, match="Post-validation failed"):
        post_validate(mock_iam, candidates, mode=MODE_DEACTIVATE, dry_run=False)
