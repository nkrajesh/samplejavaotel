import csv
import io
import json
import time
import boto3


def create_clients():
    """Creates live boto3 IAM and S3 clients."""
    return boto3.client("iam"), boto3.client("s3")


def fetch_credential_report_rows(iam_client, max_attempts: int = 10, sleep_sec: float = 2.0) -> list[dict]:
    """Generates and downloads the live AWS IAM Credential Report as row dicts."""
    for _ in range(max_attempts):
        resp = iam_client.generate_credential_report()
        if resp["State"] == "COMPLETE":
            break
        time.sleep(sleep_sec)
    else:
        raise TimeoutError("Timed out waiting for AWS IAM credential report.")

    content = iam_client.get_credential_report()["Content"].decode("utf-8")
    return list(csv.DictReader(io.StringIO(content)))


def list_user_access_key_ids(iam_client, username: str) -> list[str]:
    """Fetches actual AccessKeyIds ordered oldest-to-newest to align with key_1 / key_2."""
    resp = iam_client.list_access_keys(UserName=username)
    metadata = sorted(resp.get("AccessKeyMetadata", []), key=lambda k: k["CreateDate"])
    return [item["AccessKeyId"] for item in metadata]


def deactivate_access_key(iam_client, username: str, access_key_id: str) -> None:
    """Sets an IAM access key status to Inactive."""
    iam_client.update_access_key(UserName=username, AccessKeyId=access_key_id, Status="Inactive")


def delete_access_key(iam_client, username: str, access_key_id: str) -> None:
    """Permanently deletes an IAM access key."""
    iam_client.delete_access_key(UserName=username, AccessKeyId=access_key_id)


def upload_json_to_s3(s3_client, bucket: str, key: str, payload: dict) -> str:
    """Archives an audit or snapshot JSON document to S3."""
    s3_client.put_object(
        Bucket=bucket,
        Key=key,
        Body=json.dumps(payload, indent=2).encode("utf-8"),
        ContentType="application/json",
    )
    return f"s3://{bucket}/{key}"
