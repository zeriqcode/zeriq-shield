
from main import analyze_url


def test_normal_url():
    result = analyze_url("https://example.com")
    assert result["score"] == 0
    assert result["risk"] == "LOW"


def test_insecure_http():
    result = analyze_url("http://example.com")
    assert result["score"] >= 15


def test_ip_address():
    result = analyze_url("http://192.0.2.1")
    assert result["score"] >= 40


def test_phishing_keywords():
    result = analyze_url(
        "https://example.com/verify-account"
    )
    assert result["score"] >= 10


def test_invalid_url():
    result = analyze_url("https://")
    assert "error" in result


def test_unsupported_protocol():
    result = analyze_url("ftp://example.com")
    assert "error" in result


def test_missing_scheme():
    result = analyze_url("example.com")
    assert result["url"] == "https://example.com"


def test_score_limit():
    result = analyze_url(
        "http://login:password@192.0.2.1/"
        "verify-account-wallet-payment/" + "a" * 150
    )
    assert 0 <= result["score"] <= 100
