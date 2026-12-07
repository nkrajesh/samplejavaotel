from datetime import datetime, timezone
import pytest
import key_governance as domain


@pytest.mark.parametrize("is_active, age_days, expected", [
    (False, 95, domain.BUCKET_1_DELETE),
    (True,  95, domain.BUCKET_2_DEACTIVATE),
    (True,  20, domain.BUCKET_3_ACTIVE_ROLE),
    (False, 20, domain.BUCKET_4_RECENT_INACTIVE),
])
def test_classify_key(is_active, age_days, expected):
    assert domain.classify_key(is_active, age_days) == expected


def test_build_bucket_records_pure_domain():
    rows = [{
        "user": "svc-billing",
        "password_enabled": "false",
        "access_key_1_active": "true",
        "access_key_1_last_rotated": "2026-01-01T00:00:00+00:00",
        "access_key_1_last_used_date": "N/A",
        "access_key_2_active": "false",
        "access_key_2_last_rotated": "N/A",
        "access_key_2_last_used_date": "N/A",
    }]
    now = datetime(2026, 12, 6, tzinfo=timezone.utc)

    buckets = domain.build_bucket_records(
        rows=rows,
        account_id="111111111111",
        account_name="dev",
        key_id_lookup=lambda _user: ["AKIAEXAMPLE123456789"],
        now=now,
    )

    assert len(buckets[domain.BUCKET_2_DEACTIVATE]) == 1
    assert buckets[domain.BUCKET_2_DEACTIVATE][0]["access_key_id"] == "AKIAEXAMPLE123456789"
