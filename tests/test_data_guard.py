import pytest
from aegis.data_guard import validate_plaintext, SensitiveDataError

@pytest.mark.parametrize("value",[
    "Client contact is jane@example.com",
    "Call client at 868-555-1234",
    "Router address is 192.168.1.1",
    "Scope is 10.10.0.0/16",
    "Router address is fc00::1",
    "ULA range is fd12:3456::/48",
    "Link-local gateway is fe80::1",
    "Expanded ULA is fd12:0000:0000:0000:0000:0000:0000:0001",
    "Upper link-local boundary is febf::1",
    "api_key=example-secret-value",
    "-"*5+"BEGIN "+"PRIVATE KEY"+"-"*5,
])
def test_plaintext_guard_rejects_sensitive_values(value):
    with pytest.raises(SensitiveDataError):
        validate_plaintext(value)

@pytest.mark.parametrize("value",[
    "Prepare a generic network audit proposal.",
    "Our public website is trintechdigitaldefense.github.io",
    "Use the 2026-12-20 review date.",
    "Prioritize DNS and TLS hygiene.",
    "Public resolver is 2001:4860:4860::8888",
])
def test_plaintext_guard_allows_general_business_text(value):
    assert validate_plaintext(value)==value
