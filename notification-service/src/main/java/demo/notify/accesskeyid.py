import csv
from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError

iam = boto3.client("iam")


def parse_aws_timestamp(ts_str):
    """Converts an ISO timestamp string from the CSV into a UTC datetime object."""
    if not ts_str or ts_str in ("N/A", "no_information"):
        return None
    # Handle standard ISO format (e.g., 2025-11-01T14:22:10+00:00 or ...Z)
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00")).astimezone(
        timezone.utc
    )


def map_report_to_key_ids(csv_filepath):
    resolved_keys = []

    with open(csv_filepath, mode="r", encoding="utf-8") as f:
        reader = csv.DictReader(f)

        for row in reader:
            username = row["user"]

            # Skip root account (list_access_keys does not support root)
            if username == "<root_account>":
                continue

            # Check if the user has either key active in the report
            key1_active = row["access_key_1_active"] == "true"
            key2_active = row["access_key_2_active"] == "true"

            if not (key1_active or key2_active):
                continue

            # Fetch actual AccessKeyIds from IAM API
            try:
                response = iam.list_access_keys(UserName=username)
                api_keys = response.get("AccessKeyMetadata", [])
            except ClientError as e:
                print(f"Error fetching keys for {username}: {e}")
                continue

            # Match CSV slot (1 or 2) to API AccessKeyId using CreateDate == last_rotated
            for slot in ("1", "2"):
                if row[f"access_key_{slot}_active"] != "true":
                    continue

                report_created = parse_aws_timestamp(
                    row[f"access_key_{slot}_last_rotated"]
                )
                matched_key_id = "UNKNOWN"

                for key_meta in api_keys:
                    # Compare timestamps (ignoring microseconds just in case)
                    api_created = key_meta["CreateDate"].replace(microsecond=0)
                    if report_created and api_created == report_created.replace(
                        microsecond=0
                    ):
                        matched_key_id = key_meta["AccessKeyId"]
                        break

                resolved_keys.append({
                    "user": username,
                    "report_slot": f"access_key_{slot}",
                    "access_key_id": matched_key_id,
                    "last_used": row[f"access_key_{slot}_last_used_date"],
                })

    return resolved_keys


# Example usage
if __name__ == "__main__":
    keys = map_report_to_key_ids("credential_report.csv")
    for item in keys:
        print(
            f"{item['user']} | {item['report_slot']} -> "
            f"{item['access_key_id']} (Last used: {item['last_used']})"
        )
