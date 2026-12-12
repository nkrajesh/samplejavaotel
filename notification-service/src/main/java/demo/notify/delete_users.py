import argparse
import json
import boto3
from botocore.exceptions import ClientError


def verify_and_delete_user(username: str, iam) -> None:
    # 1. Live Guard: Ensure no console password or active credentials appeared since backup
    try:
        iam.get_login_profile(UserName=username)
        raise RuntimeError(
            f"Aborting {username}: Console login profile detected."
        )
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise

    active_keys = [
        k["AccessKeyId"]
        for k in iam.list_access_keys(UserName=username).get(
            "AccessKeyMetadata", []
        )
        if k["Status"] == "Active"
    ]
    if active_keys:
        raise RuntimeError(
            f"Aborting {username}: Active access keys detected: {active_keys}"
        )

    # 2. Clean up any remaining inactive keys, MFA, certs, SSH, and service creds
    for k in iam.list_access_keys(UserName=username).get(
        "AccessKeyMetadata", []
    ):
        iam.delete_access_key(UserName=username, AccessKeyId=k["AccessKeyId"])

    for m in iam.list_mfa_devices(UserName=username).get("MFADevices", []):
        serial = m["SerialNumber"]
        iam.deactivate_mfa_device(UserName=username, SerialNumber=serial)
        if serial.startswith("arn:aws:iam::"):
            iam.delete_virtual_mfa_device(SerialNumber=serial)

    for c in iam.list_signing_certificates(UserName=username).get(
        "Certificates", []
    ):
        iam.delete_signing_certificate(
            UserName=username, CertificateId=c["CertificateId"]
        )

    for s in iam.list_ssh_public_keys(UserName=username).get(
        "SSHPublicKeys", []
    ):
        iam.delete_ssh_public_key(
            UserName=username, SSHPublicKeyId=s["SSHPublicKeyId"]
        )

    for sc in iam.list_service_specific_credentials(UserName=username).get(
        "ServiceSpecificCredentials", []
    ):
        iam.delete_service_specific_credential(
            UserName=username,
            ServiceSpecificCredentialId=sc["ServiceSpecificCredentialId"],
        )

    # 3. Remove groups, managed policies, inline policies, and permissions boundary
    for g in iam.list_groups_for_user(UserName=username).get("Groups", []):
        iam.remove_user_from_group(
            GroupName=g["GroupName"], UserName=username
        )

    for p in iam.list_attached_user_policies(UserName=username).get(
        "AttachedPolicies", []
    ):
        iam.detach_user_policy(UserName=username, PolicyArn=p["PolicyArn"])

    for p_name in iam.list_user_policies(UserName=username).get(
        "PolicyNames", []
    ):
        iam.delete_user_policy(UserName=username, PolicyName=p_name)

    user_info = iam.get_user(UserName=username).get("User", {})
    if "PermissionsBoundary" in user_info:
        iam.delete_user_permissions_boundary(UserName=username)

    # 4. Delete the IAM user
    iam.delete_user(UserName=username)
    print(f"[DELETED] {username}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Delete IAM users listed in backup JSON."
    )
    parser.add_argument("--backup-json", required=True)
    parser.add_argument(
        "--dry-run", action="store_true", help="Preview deletions without executing"
    )
    args = parser.parse_args()

    with open(args.backup_json, "r", encoding="utf-8") as f:
        backup_data = json.load(f)

    users = backup_data.get("users", [])
    if not users:
        raise ValueError("Backup JSON contains 0 users. Aborting deletion.")

    iam = boto3.client("iam")
    failed = []

    for user in users:
        username = user["username"]
        if args.dry_run:
            print(f"[DRY RUN] Would verify and delete: {username}")
            continue

        try:
            verify_and_delete_user(username, iam)
        except Exception as exc:
            print(f"[ERROR] Failed to delete {username}: {exc}")
            failed.append(username)

    if failed:
        raise SystemExit(
            f"Completed with errors. Failed users: {', '.join(failed)}"
        )


if __name__ == "__main__":
    main()

