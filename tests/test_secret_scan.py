from scripts.secret_scan import scan_text

def test_secret_scanner_detects_known_token_patterns():
    assert "github_token" in scan_text("token=ghp_abcdefghijklmnopqrstuvwxyz0123456789")

def test_secret_scanner_detects_private_keys():
    assert "private_key" in scan_text("-----BEGIN OPENSSH PRIVATE KEY-----")

def test_secret_scanner_ignores_obvious_placeholders():
    assert scan_text("api_key=sample-secret-value")==[]
