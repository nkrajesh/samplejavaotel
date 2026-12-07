import boto3
from moto import mock_aws
import aws_iam_gateway as gateway


@mock_aws
def test_gateway_report_and_deactivate():
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="svc-gateway")
    key_id = iam.create_access_key(UserName="svc-gateway")["AccessKey"]["AccessKeyId"]

    rows = gateway.fetch_credential_report_rows(iam)
    assert any(r["user"] == "svc-gateway" for r in rows)

    key_ids = gateway.list_user_access_key_ids(iam, "svc-gateway")
    assert key_ids == [key_id]

    gateway.deactivate_access_key(iam, "svc-gateway", key_id)
    status = iam.list_access_keys(UserName="svc-gateway")["AccessKeyMetadata"][0]["Status"]
    assert status == "Inactive"
