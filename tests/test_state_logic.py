from sa_domain_watch.models import RegistrationInfo, ScanResult
from sa_domain_watch.scanner import _score


def test_score_caps_at_100():
    result = ScanResult(
        target_name="x",
        protected_domain="x.sa",
        owner_contact="",
        candidate_domain="x.se",
        candidate_tld="se",
        checked_at="2026-09-07T00:00:00+00:00",
        registration=RegistrationInfo(status="registered", source="rdap"),
        dns_active=True,
        http_active=True,
        observed=True,
        is_new=True,
        recent_registration=True,
    )
    assert _score(result, 30) == 100
