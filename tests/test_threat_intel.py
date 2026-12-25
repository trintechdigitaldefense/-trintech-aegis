from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from aegis.threat_intel import (
    CaseStatus,
    Confidence,
    EvidenceRecord,
    IndicatorType,
    ThreatCase,
    ThreatIndicator,
    TimelineEvent,
    exact_indicator_match,
    normalize_indicator,
    sha256_bytes,
)


def test_sha256_hashes_exact_bytes():
    assert sha256_bytes(b"evidence") == "evidence".encode().hex() if False else sha256_bytes(b"evidence") == __import__("hashlib").sha256(b"evidence").hexdigest()


def test_case_requires_timezone_and_rejects_extra_fields():
    with pytest.raises(ValidationError):
        ThreatCase(case_id="TTD-AB12CD34", title="Scam report", category="phishing",
                   created_at=datetime(2026, 12, 25))
    with pytest.raises(ValidationError):
        ThreatCase(case_id="TTD-AB12CD34", title="Scam report", category="phishing",
                   created_at=datetime.now(timezone.utc), elector_address="private")


def test_case_accepts_valid_case():
    case = ThreatCase(case_id="TTD-AB12CD34", title="Reported phishing", category="phishing",
                      created_at=datetime.now(timezone.utc), status=CaseStatus.TRIAGE)
    assert case.status == CaseStatus.TRIAGE


def test_evidence_requires_digest_and_bounded_size():
    with pytest.raises(ValidationError):
        EvidenceRecord(evidence_id="EVD-AB12CD34", case_id="TTD-AB12CD34",
                       filename="message.txt", media_type="text/plain", byte_size=12,
                       sha256="bad", collected_at=datetime.now(timezone.utc),
                       source_description="User supplied message")
    with pytest.raises(ValidationError):
        EvidenceRecord(evidence_id="EVD-AB12CD34", case_id="TTD-AB12CD34",
                       filename="large.bin", media_type="application/octet-stream",
                       byte_size=6 * 1024 * 1024, sha256="a" * 64,
                       collected_at=datetime.now(timezone.utc),
                       source_description="User supplied file")


def test_url_normalisation_removes_fragment_and_lowercases_host():
    assert normalize_indicator(IndicatorType.URL, "HTTPS://Example.COM/path#section") == "https://example.com/path"


def test_url_rejects_embedded_credentials():
    with pytest.raises(ValueError):
        normalize_indicator(IndicatorType.URL, "https://user:pass@example.com/")


def test_domain_normalisation_is_ascii_and_lowercase():
    assert normalize_indicator(IndicatorType.DOMAIN, "ExAmPlE.com.") == "example.com"


def test_domain_rejects_single_label_and_invalid_host():
    with pytest.raises(ValueError):
        normalize_indicator(IndicatorType.DOMAIN, "localhost")
    with pytest.raises(ValueError):
        normalize_indicator(IndicatorType.DOMAIN, "not a domain")


def test_ip_normalisation_and_validation():
    assert normalize_indicator(IndicatorType.IP, "2001:0db8::1") == "2001:db8::1"
    with pytest.raises(ValueError):
        normalize_indicator(IndicatorType.IP, "999.1.1.1")


def test_email_preserves_local_part_and_normalises_domain():
    assert normalize_indicator(IndicatorType.EMAIL, "Alert@EXAMPLE.COM") == "Alert@example.com"


def test_file_hash_normalisation():
    assert normalize_indicator(IndicatorType.FILE_HASH, "A" * 64) == "a" * 64
    with pytest.raises(ValueError):
        normalize_indicator(IndicatorType.FILE_HASH, "not-a-hash")


def test_phone_is_only_canonicalised_as_reported_indicator():
    assert normalize_indicator(IndicatorType.PHONE, "+1 (868) 555-0100") == "18685550100"


def test_exact_match_does_not_match_different_indicator_types():
    now = datetime.now(timezone.utc)
    left = ThreatIndicator(indicator_id="IOC-AB12CD34", case_id="TTD-AB12CD34",
                           indicator_type=IndicatorType.DOMAIN, value="example.com",
                           source_description="Reported in message", observed_at=now,
                           confidence=Confidence.LOW)
    right = ThreatIndicator(indicator_id="IOC-CD34EF56", case_id="TTD-CD34EF56",
                            indicator_type=IndicatorType.URL, value="https://example.com/",
                            source_description="Observed in report", observed_at=now)
    assert exact_indicator_match(left, right) is False


def test_exact_match_is_a_candidate_not_an_attribution():
    now = datetime.now(timezone.utc)
    left = ThreatIndicator(indicator_id="IOC-AB12CD34", case_id="TTD-AB12CD34",
                           indicator_type=IndicatorType.DOMAIN, value="EXAMPLE.com",
                           source_description="Reported in message", observed_at=now)
    right = ThreatIndicator(indicator_id="IOC-CD34EF56", case_id="TTD-CD34EF56",
                            indicator_type=IndicatorType.DOMAIN, value="example.com.",
                            source_description="Observed in report", observed_at=now)
    assert exact_indicator_match(left, right) is True
