import argparse
import json
from pathlib import Path
import boto3
from botocore.exceptions import ClientError

BASE_DIR = Path(__file__).resolve().parent

DEFAULT_TAGS = [
    {"Key": "Project", "Value": "iam-key-governance"},
    {"Key": "ManagedBy", "Value": "python-iac"},
    {"Key": "Owner", "Value": "platform-security"},
]


def load_json(relative_path: str) -> str:
  file_path = BASE_DIR / relative_path
  # Validate JSON syntax before sending to AWS
  data = json.loads(file_path.read_text(encoding="utf-8"))
  return json.dumps(data)

def load_json(relative_path: str, account_id: str) -> str:
  file_path = BASE_DIR / relative_path
  raw_text = file_path.read_text(encoding="utf-8")

  # Swap placeholder with the active 12-digit AWS Account ID
  rendered_text = raw_text.replace("${ACCOUNT_ID}", account_id)

  # Validate that the final JSON is syntactically valid before calling AWS
  data = json.loads(rendered_text)
  return json.dumps(data)


def upsert_managed_policy(
    iam_client,
    account_id: str,
    policy_name: str,
    policy_doc: str,
    tags: list[dict],
) -> str:
  policy_arn = f"arn:aws:iam::{account_id}:policy/{policy_name}"
  try:
    iam_client.create_policy(
        PolicyName=policy_name, PolicyDocument=policy_doc, Tags=tags
    )
    print(f"Created managed policy: {policy_name}")
  except ClientError as exc:
    if exc.response["Error"]["Code"] != "EntityAlreadyExists":
      raise
    versions = iam_client.list_policy_versions(PolicyArn=policy_arn)["Versions"]
    non_default = [v for v in versions if not v["IsDefaultVersion"]]
    if len(versions) >= 5 and non_default:
      oldest = sorted(non_default, key=lambda v: v["CreateDate"])[0]
      iam_client.delete_policy_version(
          PolicyArn=policy_arn, VersionId=oldest["VersionId"]
      )

    iam_client.create_policy_version(
        PolicyArn=policy_arn, PolicyDocument=policy_doc, SetAsDefault=True
    )
    iam_client.tag_policy(PolicyArn=policy_arn, Tags=tags)
    print(f"Updated managed policy & tags: {policy_name}")

  return policy_arn


def upsert_role(
    iam_client,
    role_name: str,
    trust_doc: str,
    managed_policy_arn: str,
    tags: list[dict],
) -> None:
  try:
    iam_client.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=trust_doc, Tags=tags
    )
    print(f"Created role: {role_name}")
  except ClientError as exc:
    if exc.response["Error"]["Code"] != "EntityAlreadyExists":
      raise
    iam_client.update_assume_role_policy(
        RoleName=role_name, PolicyDocument=trust_doc
    )
    iam_client.tag_role(RoleName=role_name, Tags=tags)
    print(f"Updated trust policy & tags for role: {role_name}")

  iam_client.attach_role_policy(
      RoleName=role_name, PolicyArn=managed_policy_arn
  )
  print(f"Attached {managed_policy_arn} -> {role_name}")



def main() -> None:
  parser = argparse.ArgumentParser(
      description="Provision IAM policies and roles from JSON files."
  )
  parser.add_argument(
      "--include-local-test-roles",
      action="store_true",
      help="Also create LocalTestReadOnlyRole and LocalTestCleanupRole",
  )
  args = parser.parse_args()

  session = boto3.Session()
  sts = session.client("sts")
  iam = session.client("iam")

  identity = sts.get_caller_identity()
  account_id = identity["Account"]
  print(
      f"Provisioning IAM resources in AWS Account: {account_id}"
      f" ({identity['Arn']})\n"
  )

  # 1. Load JSON files checked into GitHub
  readonly_policy_doc = load_json("policies/readonly_policy.json")
  cleanup_policy_doc = load_json("policies/cleanup_policy.json")
  gh_readonly_trust = load_json("trust/github_readonly_trust.json")
  gh_cleanup_trust = load_json("trust/github_cleanup_trust.json")

  readonly_policy_doc = load_json("policies/readonly_policy.json", account_id)
cleanup_policy_doc = load_json("policies/cleanup_policy.json", account_id)
gh_readonly_trust = load_json("trust/github_readonly_trust.json", account_id)
gh_cleanup_trust = load_json("trust/github_cleanup_trust.json", account_id)


  # 2. Create/Update Customer Managed Policies
  readonly_arn = upsert_managed_policy(
      iam, account_id, "ReadOnlyPolicy", readonly_policy_doc
  )
  cleanup_arn = upsert_managed_policy(
      iam, account_id, "CleanupPolicy", cleanup_policy_doc
  )

  # 3. Create/Update Production/CI GitHub OIDC Roles
  upsert_role(iam, "ReadOnlyRole", gh_readonly_trust, readonly_arn)
  upsert_role(iam, "CleanupRole", gh_cleanup_trust, cleanup_arn)

  # 4. Optionally Create/Update Local SSO Test Roles (for non-prod testing)
  if args.include_local_test_roles:
    local_sso_trust = load_json("trust/local_sso_trust.json")
    upsert_role(iam, "LocalTestReadOnlyRole", local_sso_trust, readonly_arn)
    upsert_role(iam, "LocalTestCleanupRole", local_sso_trust, cleanup_arn)

  print("\nIAM provisioning complete.")


if __name__ == "__main__":
  main()
