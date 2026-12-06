# Multi-Account AWS IAM Access Key Governance

Auditable, PR-gated automation to classify, review, deactivate, and delete stale AWS IAM service account access keys across multiple AWS accounts using Python, AWS OIDC, and manual GitHub Actions workflows.

---

## 1. 4-Bucket Classification Rules

Service account access keys (IAM users without console passwords) are evaluated against a **90-day inactivity/rotation threshold** (using `last_used_date`, or `last_rotated` / creation date if never used):

| Bucket | Output CSV | Key Status (`active`) | Age (`> 90 days`?) | Governance Action |
| :--- | :--- | :---: | :---: | :--- |
| **Bucket 1** | `bucket_1_stale_inactive_delete.csv` | `false` (Inactive) | Yes (`> 90d`) | **Recommend Delete** — Already disabled and stale; safe to remove permanently. |
| **Bucket 2** | `bucket_2_stale_active_review.csv` | `true` (Active) | Yes (`> 90d`) | **Recommend Review / Deactivate** — Enabled but unused; requires owner sign-off before disabling. |
| **Bucket 3** | `bucket_3_active_current_use_role.csv` | `true` (Active) | No (`<= 90d`) | **Leave As-Is + Recommend IAM Role** — Actively used; migrate workload to IAM Roles / OIDC. |
| **Bucket 4** | `bucket_4_recently_inactive_monitor.csv` | `false` (Inactive) | No (`<= 90d`) | **Leave As-Is (Monitor)** — Recently disabled; keep during 90-day rollback buffer. |

### Edge Cases Covered
- **Empty key slots (`active == false` and `last_rotated == "N/A"`):** Skipped so users with only one access key do not generate a phantom second row.
- **Never-used keys (`last_used_date == "N/A"`):** Falls back to `last_rotated` (the key's creation timestamp) so old unused keys are classified accurately.
- **Offline mode (`--cred_report` without `boto3`):** Records `key_slot` (`access_key_1` or `access_key_2`) and marks `access_key_id` as `OFFLINE_NO_BOTO3` when AWS APIs are not queried.

---

## 2. End-to-End Manual Workflow

All executions are **100% manual (`workflow_dispatch`)** with a mandatory Pull Request approval gate before any AWS changes occur:

1. **Step 1 — Generate Audit Report & Open PR (`1-iam-key-audit-report.yml`):**
   - Triggered manually from the **Actions** tab on `main`.
   - Authenticates to each target AWS account via read-only OIDC (`IAMReportReadOnlyRole`), generates the 4-bucket CSVs, and opens a single Pull Request against `main`.
2. **Step 2 — Human Review & Merge:**
   - Reviewers inspect the PR diff under `reports/`, remove any rows requiring a temporary exception, and merge the PR into `main`.
3. **Step 3 — Execute Cleanup (`2-iam-key-cleanup.yml`):**
   - Triggered manually from `main` after merge.
   - Select `target_environment` (`non-prod` or `prod`), `action_mode` (`deactivate-stale-active` or `delete-stale-inactive`), and `dry_run` (`true` first to preview, then `false` to apply).
   - Performs pre-validation, saves a before-state backup to S3, updates/deletes the approved keys, runs post-validation, and archives the audit log to S3.

---

## 3. Local CLI Usage

### Install Dependencies
```bash
pip install boto3 pytest "moto[iam,s3]"
```

### Generate Report (Live AWS)
```bash
python scripts/generate_key_report.py \
  --account_id 111111111111 \
  --account_name dev \
  --output_dir reports/dev
```

### Generate Report (From Downloaded Credential Report CSV)
```bash
python scripts/generate_key_report.py \
  --account_id 111111111111 \
  --account_name dev \
  --cred_report ~/Downloads/credential_report.csv \
  --output_dir reports/dev
```

### Execute Cleanup (Dry-Run vs. Live)
```bash
# Preview changes (no AWS mutations)
python scripts/cleanup_keys.py \
  --account-name dev \
  --mode deactivate-stale-active \
  --reports-dir reports \
  --audit-bucket my-central-iam-audit-bucket \
  --dry-run true

# Apply changes
python scripts/cleanup_keys.py \
  --account-name dev \
  --mode deactivate-stale-active \
  --reports-dir reports \
  --audit-bucket my-central-iam-audit-bucket \
  --dry-run false
```

---

## 4. Running Unit & Integration Tests

Tests use `pytest` and `moto` (in-memory AWS mocking) and require zero live AWS credentials:

```bash
pytest -v
```
