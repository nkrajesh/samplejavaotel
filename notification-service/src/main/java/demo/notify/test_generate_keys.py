from datetime import datetime, timezone
import pytest
from generate_key_report import (
    BUCKET_1_DELETE,
    BUCKET_2_DEACTIVATE,
    BUCKET_3_ACTIVE_ROLE,
    BUCKET_4_RECENT_INACTIVE,
    calculate_age_days,
    classify_key,
)


@pytest.mark.parametrize(
    "is_active, age_days, expected_bucket",
    [
        (False, 91, BUCKET_1_DELETE),
        (True, 91, BUCKET_2_DEACTIVATE),
        (True, 90, BUCKET_3_ACTIVE_ROLE),   # Boundary: 90 days is still current
        (True, 15, BUCKET_3_ACTIVE_ROLE),
        (False, 45, BUCKET_4_RECENT_INACTIVE),
    ],
)
def test_classify_key_buckets(is_active, age_days, expected_bucket):
    assert classify_key(is_active, age_days, threshold_days=90) == expected_bucket


def test_calculate_age_falls_back_to_last_rotated_when_never_used():
    now = datetime(2026, 12, 6, tzinfo=timezone.utc)
    age = calculate_age_days("N/A", "2026-09-01T00:00:00+00:00", now)
    assert age == 96
