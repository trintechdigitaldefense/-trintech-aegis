from scripts.secret_scan import scan_text

def test_secret_scanner_detects_known_token_patterns():
    fake_token="ghp_"+"abcdefghijklmnopqrstuvwxyz0123456789"
    assert "github_token" in scan_text("token="+fake_token)

def test_secret_scanner_detects_private_keys():
    marker="-"*5+"BEGIN OPENSSH PRIVATE KEY"+"-"*5
    assert "private_key" in scan_text(marker)

def test_secret_scanner_ignores_obvious_placeholders():
    assert scan_text("api_key=sample-secret-value")==[]
