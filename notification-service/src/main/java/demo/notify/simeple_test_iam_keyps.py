from datetime import datetime, timedelta, timezone
import boto3
import pytest
from moto import mock_aws
from iam_keys import classify_key, generate_report, run_cleanup


@pytest.mark.parametrize("active, age, expected", [
    (False, 95, "bucket_1_delete"),
    (True,  95, "bucket_2_deactivate"),
    (True,  10, "bucket_3_use_role"),
    (False, 10, "bucket_4_recent_inactive"),
])
def test_classify_key(active, age, expected):
    assert classify_key(active, age) == expected


@mock_aws
def test_report_and_deactivate_flow(tmp_path):
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="svc-test")
    key_id = iam.create_access_key(UserName="svc-test")["AccessKey"]["AccessKeyId"]

    # 1. Generate report 100 days in the future
    buckets = generate_report(iam, "111111111111", "dev", tmp_path, now=datetime.now(timezone.utc) + timedelta(days=100))
    assert len(buckets["bucket_2_deactivate"]) == 1

    # 2. Dry-run keeps key Active
    run_cleanup(iam, "dev", tmp_path / "bucket_2_deactivate.csv", action="deactivate", dry_run=True)
    assert iam.list_access_keys(UserName="svc-test")["AccessKeyMetadata"][0]["Status"] == "Active"

    # 3. Live run sets key Inactive
    run_cleanup(iam, "dev", tmp_path / "bucket_2_deactivate.csv", action="deactivate", dry_run=False)
    assert iam.list_access_keys(UserName="svc-test")["AccessKeyMetadata"][0]["Status"] == "Inactive"
