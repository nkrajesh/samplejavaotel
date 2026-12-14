import json
from pathlib import Path
from unittest.mock import patch
import boto3
from moto import mock_aws
import pytest

from iac import provision_iam


@pytest.fixture
def aws_credentials(monkeypatch):
  monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
  monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
  monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
  monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
  monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


def test_checked_in_json_files_are_valid():
  """Verify all JSON policy and trust files in iac/ parse cleanly and have required IAM keys."""
  iac_dir = Path(provision_iam.__file__).resolve().parent
  json_files = list(iac_dir.rglob("*.json"))
  assert len(json_files) >= 4, "Expected policy and trust JSON files in iac/"

  for file_path in json_files:
    data = json.loads(file_path.read_text(encoding="utf-8"))
    assert data.get("Version") == "2012-10-17", f"Missing Version in {file_path}"
    assert (
        "Statement" in data and len(data["Statement"]) > 0
    ), f"Empty Statement in {file_path}"


@mock_aws
def test_provision_iam_prod_mode_excludes_local_test_roles(aws_credentials):
  """Verify running without --include-local-test-roles creates only CI roles and policies."""
  with patch("sys.argv", ["provision_iam.py"]):
    provision_iam.main()

  iam = boto3.client("iam")
  roles = {r["RoleName"] for r in iam.list_roles()["Roles"]}

  assert "ReadOnlyRole" in roles
  assert "CleanupRole" in roles
  assert "LocalTestReadOnlyRole" not in roles
  assert "LocalTestCleanupRole" not in roles

  # Verify ReadOnlyPolicy is attached to ReadOnlyRole
  attached = iam.list_attached_role_policies(RoleName="ReadOnlyRole")[
      "AttachedPolicies"
  ]
  assert any(p["PolicyName"] == "ReadOnlyPolicy" for p in attached)


@mock_aws
def test_provision_iam_nonprod_mode_and_idempotency(aws_credentials):
  """Verify --include-local-test-roles creates all 4 roles and re-running updates cleanly."""
  with patch(
      "sys.argv", ["provision_iam.py", "--include-local-test-roles"]
  ):
    # Run twice to verify idempotency (policy versioning + trust policy updates)
    provision_iam.main()
    provision_iam.main()

  iam = boto3.client("iam")
  roles = {r["RoleName"] for r in iam.list_roles()["Roles"]}

  assert {
      "ReadOnlyRole",
      "CleanupRole",
      "LocalTestReadOnlyRole",
      "LocalTestCleanupRole",
  }.issubset(roles)

  # Verify policy version incremented cleanly on second run without failing
  account_id = boto3.client("sts").get_caller_identity()["Account"]
  versions = iam.list_policy_versions(
      PolicyArn=f"arn:aws:iam::{account_id}:policy/ReadOnlyPolicy"
  )["Versions"]
  assert len(versions) == 2

@mock_aws
def test_account_id_placeholder_is_replaced(aws_credentials):
  """Verify ${ACCOUNT_ID} placeholders are replaced with the 12-digit account ID in AWS."""
  with patch("sys.argv", ["provision_iam.py"]):
    provision_iam.main()

  iam = boto3.client("iam")
  account_id = boto3.client("sts").get_caller_identity()["Account"]

  # 1. Check Trust Policy on ReadOnlyRole
  role = iam.get_role(RoleName="ReadOnlyRole")["Role"]
  trust_str = json.dumps(role["AssumeRolePolicyDocument"])
  assert "${ACCOUNT_ID}" not in trust_str
  assert account_id in trust_str

  # 2. Check Default Policy Document on CleanupPolicy
  policy_arn = f"arn:aws:iam::{account_id}:policy/CleanupPolicy"
  policy_meta = iam.get_policy(PolicyArn=policy_arn)["Policy"]
  version_doc = iam.get_policy_version(
      PolicyArn=policy_arn, VersionId=policy_meta["DefaultVersionId"]
  )["PolicyVersion"]["Document"]
  policy_str = json.dumps(version_doc)
  assert "${ACCOUNT_ID}" not in policy_str
  assert f"arn:aws:iam::{account_id}:user/*" in policy_str

@mock_aws
def test_tags_applied_to_roles_and_policies(aws_credentials):
  """Verify DEFAULT_TAGS are applied to both IAM roles and managed policies."""
  with patch("sys.argv", ["provision_iam.py", "--include-local-test-roles"]):
    provision_iam.main()

  iam = boto3.client("iam")
  account_id = boto3.client("sts").get_caller_identity()["Account"]
  expected_tags = {t["Key"]: t["Value"] for t in provision_iam.DEFAULT_TAGS}

  # 1. Verify tags on roles
  for role_name in [
      "ReadOnlyRole",
      "CleanupRole",
      "LocalTestReadOnlyRole",
      "LocalTestCleanupRole",
  ]:
    actual_role_tags = {
        t["Key"]: t["Value"]
        for t in iam.list_role_tags(RoleName=role_name)["Tags"]
    }
    assert expected_tags.items() <= actual_role_tags.items()

  # 2. Verify tags on managed policies
  for policy_name in ["ReadOnlyPolicy", "CleanupPolicy"]:
    policy_arn = f"arn:aws:iam::{account_id}:policy/{policy_name}"
    actual_policy_tags = {
        t["Key"]: t["Value"]
        for t in iam.list_policy_tags(PolicyArn=policy_arn)["Tags"]
    }
    assert expected_tags.items() <= actual_policy_tags.items()
