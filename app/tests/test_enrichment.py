import pytest
from datetime import datetime, timezone
from models.alert import SocAlertSchema, SeverityEnum, EnrichedAlertSchema
from zoneinfo import ZoneInfoNotFoundError
from detection.enrichment import calculate_severity_score, _determine_after_hours, enrich_alert


@pytest.fixture
def alert_factory():
    """Returns a function that generates valid SocAlertSchema objects with sensible defaults."""
    def _create_alert(**overrides):
        # Default valid state for the entire object
        payload = {
            "alert_id": "test-123",
            "source": "splunk",
            "alert_type": "multiple_failed_logins",
            "severity": "medium",
            "timestamp": datetime.now(),
            "entity": {
                "user": "jdoe",
                "host": "workstation-1",
                "ip": "192.168.1.1" # Default to private
            },
            "event_data": {
                "failed_attempts": 0,
                "time_window_minutes": 5,
                "target_system": "vpn"
            }
        }
        
        # 1. Safely pop 'event_data' upfront. If it's not provided, event_override is None.
        # We track a sentinel flag 'has_event_data' to know if the key was explicitly passed.
        has_event_data = "event_data" in overrides
        event_override = overrides.pop("event_data", None)
        
        if has_event_data:
            if event_override is None:
                payload["event_data"] = None
            else:
                payload["event_data"].update(event_override)
                
        # Safely handle nested 'entity' deep merging to preserve user/host
        has_entity = "entity" in overrides
        entity_override = overrides.pop("entity", None)
        if has_entity:
            if entity_override is None:
                payload["entity"] = None
            else:
                payload["entity"].update(entity_override)
                
        # 2. This is now 100% safe. overrides will NEVER contain "event_data" here.
        payload.update(overrides)
        return SocAlertSchema(**payload)
        
    return _create_alert

# --- The Parametrized Test Suite ---

@pytest.mark.parametrize("severity, failed_attempts, after_hours, is_private, expected", [
    # Case 1: Quiet Baseline (20 + 0 + 0 + 0 = 20)
    ("low", 3, False, True, 20),
    
    # Case 2: After-Hours External Attack (40 + 15 + 10 + 10 = 75)
    ("medium", 12, True, False, 75),
    
    # Case 3: Boundary Test / Critical + After Hours (90 + 15 + 0 + 0 = 105 -> 100)
    ("critical", 0, True, True, 100),
    
    # Case 4: Resiliency Test (event_data is None) (70 + 0 + 10 + 0 = 80)
    ("high", None, False, False, 80),
])
def test_calculate_severity_score(alert_factory, severity, failed_attempts, after_hours, is_private, expected):
    """Verifies that the severity math and safety guardrails hold true across all alert types."""
    
    # Setup: Create alert with specific test state
    if failed_attempts is None:
        # Simulate Case 4: No event data at all
        alert = alert_factory(severity=severity, event_data=None)
    else:
        # Standard override
        alert = alert_factory(
            severity=severity, 
            event_data={"failed_attempts": failed_attempts}
        )
    
    # Action: Run the scoring engine
    result = calculate_severity_score(alert, is_after_hours=after_hours, ip_is_private=is_private)
    
    # Assertion
    assert result == expected
    
    
    
    


# --- The Parametrized Test Suite for Happy & Boundary Paths ---

@pytest.mark.parametrize("utc_hour, day_of_month, target_tz, expected_result", [
    # Case 1: 14:00 UTC is 10:00 AM in New York on a Tuesday (June 9, 2026) -> Business Hours
    (14, 9, "America/New_York", False),
    
    # Case 2: 04:00 UTC is 12:00 AM (Midnight) in New York on a Tuesday (June 9, 2026) -> After Hours
    (4, 9, "America/New_York", True),
    
    # Case 3: 14:00 UTC is 10:00 AM in New York, but on a Saturday (June 13, 2026) -> Weekend Exception
    (14, 13, "America/New_York", True),
])
def test_determine_after_hours_scenarios(monkeypatch, utc_hour, day_of_month, target_tz, expected_result):
    """Verifies timezone shifting and weekend validation math against clean environment parameters."""
    
    # Setup: Use monkeypatch to isolate the environment variable configuration for this test thread execution
    monkeypatch.setenv("TARGET_TIMEZONE", target_tz)
    
    # Build a deterministic UTC timestamp based on our 2026 context timeline
    test_timestamp = datetime(2026, 6, day_of_month, utc_hour, 0, 0, tzinfo=timezone.utc)
    
    # Action
    result = _determine_after_hours(test_timestamp)
    
    # Assertion
    assert result is expected_result


# --- Test Case 4: Testing the Exception Handling / Fail-Secure Boundary ---

def test_determine_after_hours_invalid_timezone_fallback(monkeypatch):
    """Verifies that an unparseable or corrupt timezone string forces a safe default (True)."""
    
    # Setup: Inject a bad timezone string that will break ZoneInfo lookup compilation
    monkeypatch.setenv("TARGET_TIMEZONE", "Cybertron/Decepticon_HQ")
    
    # Standard arbitrary Tuesday baseline at 2:00 PM UTC
    test_timestamp = datetime(2026, 6, 9, 14, 0, 0, tzinfo=timezone.utc)
    
    # Action
    result = _determine_after_hours(test_timestamp)
    
    # Assertion: The code caught ZoneInfoNotFoundError and smoothly returned True instead of crashing
    assert result is True
    
    
 

def test_enrich_alert_successful_integration(monkeypatch, alert_factory):
    """
    Integration Test: Verifies that the complete enrichment pipeline ingests a base alert,
    coordinates timezone/severity units, and outputs a validated EnrichedAlertSchema object.
    """
    # 1. Setup predictable context parameters (Tuesday at 10:00 AM New York time)
    monkeypatch.setenv("TARGET_TIMEZONE", "America/New_York")
    
    # 14:00 UTC = 10:00 AM Eastern (Business Hours / is_after_hours = False)
    test_utc_time = datetime(2026, 6, 9, 14, 0, 0, tzinfo=timezone.utc)
    
    # Generate a sample public IP attack baseline (Medium severity = 40 base score)
    base_alert = alert_factory(
        severity="medium",
        timestamp=test_utc_time,
        entity={"ip": "8.8.8.8"}  # Public IP (ip_is_private = False)
    )
    
    # 2. Action: Run the orchestration wrapper pipeline
    enriched_result = enrich_alert(base_alert)
    
    # 3. Assertions: Validate object contract outputs
    assert isinstance(enriched_result, EnrichedAlertSchema)
    
    # Assert fields are calculated and mapped seamlessly
    assert enriched_result.is_after_hours is False
    assert enriched_result.ip_is_private is False
    
    # Math Verification: Base (40) + Business Hours (0) + Public IP (+10) + Failed attempts (+0) = 50
    assert enriched_result.severity_score == 50
    
    # Assert structural lineage remains pristine
    assert enriched_result.alert_id == base_alert.alert_id
    assert enriched_result.entity.user == base_alert.entity.user

