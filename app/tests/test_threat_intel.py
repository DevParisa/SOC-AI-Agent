import pytest
import requests
from unittest.mock import MagicMock, patch
import config
from tools.threat_intel import check_ip_reputation

# Ensure a mock API key is present for standard execution blocks
@pytest.fixture(autouse=True)
def mock_api_key(monkeypatch):
    monkeypatch.setattr(config, "ABUSEIPDB_API_KEY", "mock_secret_key_123")


# --- Happy Paths via Mock Responses ---

@patch("tools.threat_intel.requests.get")
def test_check_ip_reputation_malicious(mock_get):
    """Case 1: Verifies correct contract translation for a highly suspicious IP (Score >= 50)."""
    # Create a dummy Response object mimicking an operational AbuseIPDB return structure
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "ipAddress": "185.220.101.1",
            "abuseConfidenceScore": 85,
            "countryCode": "DE",
            "usageType": "Tor Exit Node"
        }
    }
    mock_get.return_value = mock_response

    response = check_ip_reputation("185.220.101.1")

    # Assertions validating mapping translation logic
    assert response["is_malicious"] is True
    assert response["risk_score"] == 85
    assert "Tor Exit Node" in response["context"]
    assert response["source"] == "AbuseIPDB"
    mock_get.assert_called_once()  # Double-checks that requests.get was actually invoked


@patch("tools.threat_intel.requests.get")
def test_check_ip_reputation_clean(mock_get):
    """Case 2: Verifies correct contract translation for a benign IP (Score < 50)."""
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "ipAddress": "8.8.8.8",
            "abuseConfidenceScore": 5,
            "countryCode": "US",
            "usageType": "DNS Server"
        }
    }
    mock_get.return_value = mock_response

    response = check_ip_reputation("8.8.8.8")

    assert response["is_malicious"] is False
    assert response["risk_score"] == 5
    assert response["source"] == "AbuseIPDB"


# --- Local Validation Gateways ---

def test_check_ip_reputation_invalid_inputs(mock_api_key):
    """Case 3: Verifies that bad IP patterns are trapped locally without wasting API tokens."""
    # Scenario A: Completely empty string
    empty_res = check_ip_reputation("")
    assert empty_res["is_malicious"] is None
    assert "Empty IP" in empty_res["context"]
    assert empty_res["source"] == "Input Validation"

    # Scenario B: Unparseable garbage characters
    bad_format_res = check_ip_reputation("not-a-valid-ip-address")
    assert bad_format_res["is_malicious"] is False
    assert bad_format_res["risk_score"] == 0
    assert "Invalid IP address format" in bad_format_res["context"]


def test_check_ip_reputation_missing_config_key(monkeypatch):
    """Case 4: Verifies the short-circuit safeguard drops straight to fallback if no key is supplied."""
    # Wipe the API key config completely out for this run execution
    monkeypatch.setattr(config, "ABUSEIPDB_API_KEY", None)

    response = check_ip_reputation("8.8.8.8")

    assert response["is_malicious"] is None
    assert "Reputation is UNKNOWN" in response["context"]
    assert response["source"] == "AbuseIPDB (Fallback)"


# --- Network Failure Boundaries ---

@patch("tools.threat_intel.requests.get")
def test_check_ip_reputation_http_error_code(mock_get):
    """Case 5: Verifies that backend server degradation (like a 429 Rate Limit) is managed safely."""
    mock_response = MagicMock()
    mock_response.status_code = 429  # Too many requests error
    mock_get.return_value = mock_response

    response = check_ip_reputation("8.8.8.8")

    assert response["is_malicious"] is None
    assert "Threat intelligence service unavailable" in response["context"]
    assert response["source"] == "AbuseIPDB (Fallback)"


@patch("tools.threat_intel.requests.get")
def test_check_ip_reputation_network_timeout(mock_get):
    """Case 6: Verifies that structural network timeouts trigger immediate fallback translation without a crash."""
    # Force the requests library to immediately throw a strict connectivity exception object
    mock_get.side_effect = requests.exceptions.Timeout("Connection timed out after 3.5 seconds")

    response = check_ip_reputation("8.8.8.8")

    # Assert that the code cleanly swallowed the exception and provided the contract
    assert response["is_malicious"] is None
    assert response["source"] == "AbuseIPDB (Fallback)"