import json
import pytest
from datetime import datetime, timedelta, timezone
import config
from tools.log_query import query_logs

@pytest.fixture
def create_mock_logs(tmp_path, monkeypatch):
    """
    Factory fixture to dynamically build a temporary logs.json file.
    Automatically patches config.LOGS_PATH so tools read from this fresh playground.
    """
    def _generate(log_list):
        # Create a temporary file location
        mock_dir = tmp_path / "data"
        mock_dir.mkdir(parents=True, exist_ok=True)
        mock_file = mock_dir / "logs.json"
        
        # Write mock data payload
        mock_file.write_text(json.dumps(log_list))
        
        # Force code config to read from our temporary test file
        monkeypatch.setattr(config, "LOGS_PATH", str(mock_dir))
        return str(mock_file)
        
    return _generate


# --- Happy Paths & Logical Multi-Vector Filtering Tests ---

def test_query_logs_successful_match(create_mock_logs):
    """Case 1: Verifies standard containment search and data structure matching."""
    now_str = datetime.now(timezone.utc).isoformat()
    
    mock_dataset = [
        {"timestamp": now_str, "log_type": "authentication", "user": "jdoe", "ip": "185.220.101.1", "status": "failed"},
        {"timestamp": now_str, "log_type": "authentication", "user": "asmith", "ip": "192.168.1.5", "status": "success"}
    ]
    create_mock_logs(mock_dataset)
    
    # Action: Search explicitly for the attacker IP
    response = query_logs(query="185.220.101.1", time_window_hours=2)
    
    assert response["error"] is None
    assert response["total_matches"] == 1
    assert response["results"][0]["user"] == "jdoe"


def test_query_logs_time_window_drop(create_mock_logs):
    """Case 2: Verifies logs outside the hourly cutoff boundary are actively dropped."""
    now = datetime.now(timezone.utc)
    
    # Create one live log and one that occurred 5 hours ago
    fresh_timestamp = now.isoformat()
    stale_timestamp = (now - timedelta(hours=5)).isoformat()
    
    mock_dataset = [
        {"timestamp": fresh_timestamp, "log_type": "authentication", "user": "jdoe"},
        {"timestamp": stale_timestamp, "log_type": "authentication", "user": "jdoe"}
    ]
    create_mock_logs(mock_dataset)
    
    # Action: Look back only 2 hours. The 5-hour-old log must be dropped.
    response = query_logs(query="jdoe", time_window_hours=2)
    
    assert response["total_matches"] == 1
    assert response["results"][0]["timestamp"] == fresh_timestamp


def test_query_logs_subsystem_type_scoping(create_mock_logs):
    """Case 3: Verifies log_type category mapping blocks misaligned schemas."""
    now_str = datetime.now(timezone.utc).isoformat()
    
    mock_dataset = [
        {"timestamp": now_str, "log_type": "authentication", "user": "jdoe"},
        {"timestamp": now_str, "log_type": "firewall", "message": "Inbound block to jdoe workstation"}
    ]
    create_mock_logs(mock_dataset)
    
    # Action: Filter strictly for authentication logs
    response = query_logs(query="jdoe", time_window_hours=2, log_type="authentication")
    
    assert response["total_matches"] == 1
    assert response["log_type_scoped"] == "authentication"
    assert response["results"][0]["log_type"] == "authentication"


# --- Resiliency and Structural Fault Handling Tests ---

def test_query_logs_corrupt_data_survives(create_mock_logs):
    """Case 4: Verifies corrupted logs or non-dict array pollution does not break tool processing."""
    now_str = datetime.now(timezone.utc).isoformat()
    
    mock_dataset = [
        "CORRUPT_STRING_NOT_A_DICT",  # Should be skipped by isinstance check
        {"timestamp": "BAD_TIMESTAMP_FORMAT", "log_type": "authentication", "user": "jdoe"},  # Should skip on ValueError
        {"timestamp": now_str, "log_type": "authentication", "user": "jdoe"}  # Perfectly valid
    ]
    create_mock_logs(mock_dataset)
    
    response = query_logs(query="jdoe", time_window_hours=2)
    
    # The tool must log the issues but process the 1 valid entry perfectly
    assert response["error"] is None
    assert response["total_matches"] == 1


# --- Input Parameter Validation Guardrail Tests ---

def test_query_logs_invalid_input_parameters(create_mock_logs):
    """Case 5: Verifies strict input evaluation traps bad parameter payloads from an LLM."""
    create_mock_logs([]) # File path must exist to hit validation checks
    
    # Scenario A: LLM passes completely unsupported log category
    response_bad_type = query_logs(query="test", log_type="active_directory")
    assert response_bad_type["total_matches"] == 0
    assert "Unsupported log_type scope" in response_bad_type["error"]
    
    # Scenario B: LLM passes an uncoercible alpha string as hours integer
    response_bad_hours = query_logs(query="test", time_window_hours="forty-eight")
    assert response_bad_hours["total_matches"] == 0
    assert "Invalid time_window_hours" in response_bad_hours["error"]