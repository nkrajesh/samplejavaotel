import csv
from unittest.mock import MagicMock, patch
import cli
import key_governance as domain


def test_cli_run_report_offline_csv(tmp_path):
    cred_csv = tmp_path / "cred.csv"
    cred_csv.write_text(
        "user,password_enabled,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,"
        "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date\n"
        "svc-cli,false,true,2026-01-01T00:00:00+00:00,2026-01-05T00:00:00+00:00,false,N/A,N/A\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"

    buckets = cli.run_report(
        account_id="111111111111",
        account_name="dev",
        output_dir=out_dir,
        cred_report=cred_csv,
    )

    assert len(buckets[domain.BUCKET_2_DEACTIVATE]) == 1
    assert (out_dir / "bucket_2_stale_active_review.csv").exists()


@patch("cli.gateway")
def test_cli_run_cleanup_dry_run_vs_live(mock_gateway, tmp_path):
    mock_iam, mock_s3 = MagicMock(), MagicMock()
    mock_gateway.create_clients.return_value = (mock_iam, mock_s3)

    # Seed approved Bucket 2 CSV
    csv_file = tmp_path / "bucket_2_stale_active_review.csv"
    with csv_file.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["account_name", "username", "access_key_id"])
        writer.writeheader()
        writer.writerow({"account_name": "dev", "username": "svc-cli", "access_key_id": "AKIA1234567890ABCDEF"})

    # 1. Dry-run must NOT call deactivate_access_key
    dry_res = cli.run_cleanup("dev", domain.MODE_DEACTIVATE, tmp_path, dry_run=True)
    assert dry_res["actions"][0]["result"] == "DRY_RUN_SKIPPED"
    mock_gateway.deactivate_access_key.assert_not_called()

    # 2. Live run MUST call deactivate_access_key once
    live_res = cli.run_cleanup("dev", domain.MODE_DEACTIVATE, tmp_path, dry_run=False)
    assert live_res["actions"][0]["result"] == "DEACTIVATED"
    mock_gateway.deactivate_access_key.assert_called_once_with(mock_iam, "svc-cli", "AKIA1234567890ABCDEF")
