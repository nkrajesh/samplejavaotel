import argparse
import json
import boto3
from botocore.exceptions import ClientError

READ_DEACTIVATE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CredentialReportAndReadInspection",
            "Effect": "Allow",
            "Action": [
                "iam:GenerateCredentialReport",
                "iam:GetCredentialReport",
                "iam:GetUser",
                "iam:GetLoginProfile",
                "iam:ListAccessKeys",
                "iam:GetAccessKeyLastUsed",
                "iam:ListMFADevices",
                "iam:ListSigningCertificates",
                "iam:ListSSHPublicKeys",
                "iam:ListServiceSpecificCredentials",
                "iam:ListGroupsForUser",
                "iam:ListAttachedUserPolicies",
                "iam:ListUserPolicies",
                "iam:GetUserPolicy",
            ],
            "Resource": "*",
        },
        {
            "Sid": "DeactivateAccessKeysOnly",
            "Effect": "Allow",
            "Action": ["iam:UpdateAccessKey"],
            "Resource": "arn:aws:iam::*:user/*",
        },
    ],
}

DELETE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DestructiveKeyAndUserCleanup",
            "Effect": "Allow",
            "Action": [
                "iam:DeleteAccessKey",
                "iam:DeleteLoginProfile",
                "iam:DeactivateMFADevice",
                "iam:DeleteVirtualMFADevice",
                "iam:DeleteSigningCertificate",
                "iam:DeleteSSHPublicKey",
                "iam:DeleteServiceSpecificCredential",
                "iam:RemoveUserFromGroup",
                "iam:DetachUserPolicy",
                "iam:DeleteUserPolicy",
                "iam:DeleteUserPermissionsBoundary",
                "iam:DeleteUser",
            ],
            "Resource": [
                "arn:aws:iam::*:user/*",
                "arn:aws:iam::*:group/*",
                "arn:aws:iam::*:mfa/*",
            ],
        }
    ],
}


def upsert_policy(
    iam,
    account_id: str,
    policy_name: str,
    policy_doc: dict,
    description: str,
    role_name: str | None = None,
) -> str:
    policy_arn = f"arn:aws:iam::{account_id}:policy/{policy_name}"
    policy_json = json.dumps(policy_doc)

    try:
        resp = iam.create_policy(
            PolicyName=policy_name,
            PolicyDocument=policy_json,
            Description=description,
        )
        policy_arn = resp["Policy"]["Arn"]
        print(f"[CREATED] {policy_arn}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "EntityAlreadyExists":
            versions = iam.list_policy_versions(PolicyArn=policy_arn).get(
                "Versions", []
            )
            non_default = [v for v in versions if not v["IsDefaultVersion"]]
            if len(versions) >= 5 and non_default:
                oldest = sorted(non_default, key=lambda v: v["CreateDate"])[0]
                iam.delete_policy_version(
                    PolicyArn=policy_arn, VersionId=oldest["VersionId"]
                )

            ver_resp = iam.create_policy_version(
                PolicyArn=policy_arn,
                PolicyDocument=policy_json,
                SetAsDefault=True,
            )
            print(
                f"[UPDATED] {policy_arn} ->"
                f" {ver_resp['PolicyVersion']['VersionId']}"
            )
        else:
            raise

    if role_name:
        iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
        print(f"[ATTACHED] {policy_name} -> {role_name}")

    return policy_arn


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Create split Read/Deactivate and Delete IAM policies."
    )
    parser.add_argument(
        "--read-role",
        default=None,
        help="Optional IAM role name for Read/Deactivate policy",
    )
    parser.add_argument(
        "--delete-role",
        default=None,
        help="Optional IAM role name for Delete policy",
    )
    args = parser.parse_args()

    iam = boto3.client("iam")
    account_id = boto3.client("sts").get_caller_identity()["Account"]

    upsert_policy(
        iam=iam,
        account_id=account_id,
        policy_name="IamGovernanceReadAndDeactivatePolicy",
        policy_doc=READ_DEACTIVATE_POLICY,
        description=(
            "Read IAM credential reports, inspect users, and deactivate access"
            " keys."
        ),
        role_name=args.read_role,
    )

    upsert_policy(
        iam=iam,
        account_id=account_id,
        policy_name="IamGovernanceDeletePolicy",
        policy_doc=DELETE_POLICY,
        description=(
            "Delete IAM access keys, detach dependencies, and delete IAM users."
        ),
        role_name=args.delete_role,
    )


if __name__ == "__main__":
    main()

