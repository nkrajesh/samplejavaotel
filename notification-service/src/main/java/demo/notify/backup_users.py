import argparse
import csv
from datetime import datetime, timezone
import json
import boto3
from botocore.exceptions import ClientError


def snapshot_user(username: str, iam) -> dict:
    user_data = iam.get_user(UserName=username)["User"]

    try:
        iam.get_login_profile(UserName=username)
        has_login_profile = True
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            has_login_profile = False
        else:
            raise

    groups = [
        g["GroupName"]
        for g in iam.list_groups_for_user(UserName=username).get("Groups", [])
    ]
    managed_policies = [
        {"policy_name": p["PolicyName"], "policy_arn": p["PolicyArn"]}
        for p in iam.list_attached_user_policies(UserName=username).get(
            "AttachedPolicies", []
        )
    ]
    inline_policies = [
        {
            "policy_name": p_name,
            "policy_document": iam.get_user_policy(
                UserName=username, PolicyName=p_name
            )["PolicyDocument"],
        }
        for p_name in iam.list_user_policies(UserName=username).get(
            "PolicyNames", []
        )
    ]

    return {
        "username": username,
        "user_arn": user_data["Arn"],
        "create_date": user_data["CreateDate"].isoformat(),
        "tags": user_data.get("Tags", []),
        "safety_checks": {
            "has_login_profile": has_login_profile,
            "remaining_access_keys": [
                {"access_key_id": k["AccessKeyId"], "status": k["Status"]}
                for k in iam.list_access_keys(UserName=username).get(
                    "AccessKeyMetadata", []
                )
            ],
            "mfa_devices": [
                m["SerialNumber"]
                for m in iam.list_mfa_devices(UserName=username).get(
                    "MFADevices", []
                )
            ],
            "signing_certificates": [
                {"certificate_id": c["CertificateId"], "status": c["Status"]}
                for c in iam.list_signing_certificates(UserName=username).get(
                    "Certificates", []
                )
            ],
            "ssh_public_keys": [
                {"ssh_public_key_id": k["SSHPublicKeyId"], "status": k["Status"]}
                for k in iam.list_ssh_public_keys(UserName=username).get(
                    "SSHPublicKeys", []
                )
            ],
            "service_specific_credentials": [
                {
                    "credential_id": c["ServiceSpecificCredentialId"],
                    "service_name": c["ServiceName"],
                    "status": c["Status"],
                }
                for c in iam.list_service_specific_credentials(
                    UserName=username
                ).get("ServiceSpecificCredentials", [])
            ],
        },
        "permissions_backup": {
            "permissions_boundary_arn": user_data.get(
                "PermissionsBoundary", {}
            ).get("PermissionsBoundaryArn"),
            "groups": groups,
            "attached_managed_policies": managed_policies,
            "inline_policies": inline_policies,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Backup approved IAM users to JSON."
    )
    parser.add_argument("--approval-csv", required=True)
    parser.add_argument("--output-json", required=True)
    parser.add_argument(
        "--run-id",
        default=datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"),
    )
    args = parser.parse_args()

    iam = boto3.client("iam")
    account_id = boto3.client("sts").get_caller_identity()["Account"]

    with open(args.approval_csv, "r", encoding="utf-8-sig") as f:
        approved_users = sorted({
            row["username"].strip()
            for row in csv.DictReader(f)
            if row.get("safe_to_delete", "").strip().lower() == "true"
            and row.get("username", "").strip()
        })

    if not approved_users:
        raise ValueError(
            "No users marked safe_to_delete=true in approval CSV. Aborting."
        )

    payload = {
        "metadata": {
            "run_id": args.run_id,
            "aws_account_id": account_id,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "user_count": len(approved_users),
        },
        "users": [snapshot_user(u, iam) for u in approved_users],
    }

    with open(args.output_json, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    print(
        f"Backed up {len(approved_users)} approved users -> {args.output_json}"
    )


if __name__ == "__main__":
    main()

