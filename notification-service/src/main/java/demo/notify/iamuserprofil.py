import argparse
import csv
from datetime import datetime, timezone
import json
import boto3
from botocore.exceptions import ClientError


def evaluate_user(username: str, iam) -> tuple[dict | None, dict]:
    try:
        user_data = iam.get_user(UserName=username)["User"]
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            return None, {
                "username": username,
                "safe_to_delete": "false",
                "reason": "USER_NOT_FOUND",
            }
        raise

    # 1. Safety Checks
    try:
        iam.get_login_profile(UserName=username)
        has_login_profile = True
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            has_login_profile = False
        else:
            raise

    remaining_keys = [
        {"access_key_id": k["AccessKeyId"], "status": k["Status"]}
        for k in iam.list_access_keys(UserName=username).get(
            "AccessKeyMetadata", []
        )
    ]
    mfa_devices = [
        m["SerialNumber"]
        for m in iam.list_mfa_devices(UserName=username).get("MFADevices", [])
    ]
    signing_certs = [
        {"certificate_id": c["CertificateId"], "status": c["Status"]}
        for c in iam.list_signing_certificates(UserName=username).get(
            "Certificates", []
        )
    ]
    ssh_keys = [
        {"ssh_public_key_id": k["SSHPublicKeyId"], "status": k["Status"]}
        for k in iam.list_ssh_public_keys(UserName=username).get(
            "SSHPublicKeys", []
        )
    ]
    service_creds = [
        {
            "credential_id": c["ServiceSpecificCredentialId"],
            "service_name": c["ServiceName"],
            "status": c["Status"],
        }
        for c in iam.list_service_specific_credentials(UserName=username).get(
            "ServiceSpecificCredentials", []
        )
    ]

    blockers = []
    if has_login_profile:
        blockers.append("HAS_LOGIN_PROFILE")
    if remaining_keys:
        blockers.append("REMAINING_ACCESS_KEYS")
    if mfa_devices:
        blockers.append("MFA_ATTACHED")
    if any(c["status"] == "Active" for c in signing_certs):
        blockers.append("ACTIVE_SIGNING_CERT")
    if any(k["status"] == "Active" for k in ssh_keys):
        blockers.append("ACTIVE_SSH_KEY")
    if any(s["status"] == "Active" for s in service_creds):
        blockers.append("ACTIVE_SERVICE_CRED")

    safe_to_delete = len(blockers) == 0

    # 2. Permissions Backup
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

    json_entry = {
        "username": username,
        "user_arn": user_data["Arn"],
        "create_date": user_data["CreateDate"].isoformat(),
        "tags": user_data.get("Tags", []),
        "safety_checks": {
            "has_login_profile": has_login_profile,
            "remaining_access_keys": remaining_keys,
            "mfa_devices": mfa_devices,
            "signing_certificates": signing_certs,
            "ssh_public_keys": ssh_keys,
            "service_specific_credentials": service_creds,
            "safe_to_delete": safe_to_delete,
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

    csv_row = {
        "username": username,
        "safe_to_delete": "true" if safe_to_delete else "false",
        "reason": "READY_TO_DELETE" if safe_to_delete else "|".join(blockers),
    }

    return json_entry, csv_row


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate IAM user backup JSON and 3-column approval CSV."
    )
    parser.add_argument(
        "--input-csv",
        required=True,
        help="Input CSV file with a 'username' column",
    )
    parser.add_argument(
        "--output-json",
        default="user_backup.json",
        help="Output JSON backup file",
    )
    parser.add_argument(
        "--output-csv",
        default="user_approval.csv",
        help="Output 3-column CSV file",
    )
    parser.add_argument(
        "--run-id",
        default=datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"),
    )
    args = parser.parse_args()

    iam = boto3.client("iam")
    account_id = boto3.client("sts").get_caller_identity()["Account"]

    with open(args.input_csv, "r", encoding="utf-8-sig") as f:
        usernames = sorted({
            row["username"].strip()
            for row in csv.DictReader(f)
            if row.get("username", "").strip()
        })

    json_users = []
    csv_rows = []

    for username in usernames:
        json_entry, csv_row = evaluate_user(username, iam)
        if json_entry:
            json_users.append(json_entry)
        csv_rows.append(csv_row)

    payload = {
        "metadata": {
            "run_id": args.run_id,
            "aws_account_id": account_id,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "user_count": len(json_users),
        },
        "users": json_users,
    }

    with open(args.output_json, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    with open(args.output_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["username", "safe_to_delete", "reason"]
        )
        writer.writeheader()
        writer.writerows(csv_rows)

    print(
        f"Done. Generated {args.output_json} and {args.output_csv} for"
        f" {len(usernames)} users."
    )


if __name__ == "__main__":
    main()
