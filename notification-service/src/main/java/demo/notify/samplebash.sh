for profile in acct1-sso acct2-sso acct3-sso acct4-sso acct5-sso acct6-sso acct7-sso; do
  echo "=== Provisioning $profile ==="
  AWS_PROFILE="$profile" python iac/provision_iam.py
done
