import os
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from config import TARGET_TIMEZONE
from models.alert import SocAlertSchema, EnrichedAlertSchema
from utils.logger import get_logger

logger = get_logger(__name__)


def enrich_alert(alert: SocAlertSchema) -> EnrichedAlertSchema:
    """
    Takes a validated base alert, calculates localized and contextual telemetry,
    and returns a guaranteed EnrichedAlertSchema instance.
    """
    logger.info("Running enrichment pipeline for alert: %s", alert.alert_id)
    
    # 1. FIX: Normalize and shift timezone safely
    is_after_hours = _determine_after_hours(alert.timestamp)
    
    # 2. Defensive attribute extraction for private IP checking
    ip_is_private = False
    if hasattr(alert, 'entity') and hasattr(alert.entity, 'ip'):
        # Enforce boolean evaluation of Pydantic/IPAddress properties
        ip_is_private = bool(alert.entity.ip.is_private)
    else:
        logger.warning("Alert %s missing structural entity IP block. Defaulting private check to False.", alert.alert_id)
    
    # 3. Secure Severity Calculation
    severity_score = calculate_severity_score(alert, is_after_hours, ip_is_private)
    
    logger.debug(
        "Enrichment metrics calculated - After Hours: %s, Private IP: %s, Score: %s",
        is_after_hours, ip_is_private, severity_score
    )

    return EnrichedAlertSchema(
        **alert.model_dump(),
        is_after_hours=is_after_hours,
        ip_is_private=ip_is_private,
        severity_score=severity_score
    )


def _determine_after_hours(timestamp: datetime) -> bool:
    """Safely converts incoming timestamps to target local infrastructure time to verify business hours."""
    try:
        # Step A: Ensure the input timestamp is timezone-aware. Default to UTC if naive.
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
            
        # Step B: Load target context timezone from environment or config
        tz_env = os.getenv("TARGET_TIMEZONE", TARGET_TIMEZONE)
        local_tz = ZoneInfo(tz_env)
        
        # Step C: Convert timestamp to local target time
        localized_time = timestamp.astimezone(local_tz)
        local_hour = localized_time.hour
        
        logger.debug("Timezone normalization: %s UTC -> %s %s (Hour: %d)", 
                     timestamp.isoformat(), localized_time.isoformat(), tz_env, local_hour)
        
        # Step D: Business day validation (Optional bonus: check for weekends!)
        is_weekend = localized_time.weekday() >= 5 # 5 = Saturday, 6 = Sunday
        if is_weekend:
            return True
            
        return local_hour < 9 or local_hour >= 17

    except ZoneInfoNotFoundError:
        logger.error("Configured TARGET_TIMEZONE '%s' is invalid. Failing open to after-hours flag.", os.getenv("TARGET_TIMEZONE"))
        return True # Fail secure: assume after-hours context if calculation matrix is broken
    except Exception as e:
        logger.error("Failed executing timezone math transformation: %s. Defaulting to after-hours.", str(e))
        return True


def calculate_severity_score(alert: SocAlertSchema, is_after_hours: bool, ip_is_private: bool) -> int:
    """Helper logic to safely score the alert based on context variables without risk of crashes."""
    base_scores = {
        "low": 20,
        "medium": 40,
        "high": 70,
        "critical": 90
    }
    
    # Lowercase string conversion protects against case drift in raw SIEM inputs
    severity_str = str(alert.severity.value).lower() if hasattr(alert.severity, 'value') else str(alert.severity).lower()
    score = base_scores.get(severity_str, 30)
    
    if is_after_hours:
        score += 15  
        
    if not ip_is_private:
        score += 10  
        
    # FIX: Safely read failed_attempts using getattr() to survive non-brute-force schemas
    event_data = getattr(alert, 'event_data', None)
    if event_data:
        # Protects against field absence or None assignments
        failed_attempts = getattr(event_data, 'failed_attempts', 0)
        if isinstance(failed_attempts, (int, float)) and failed_attempts > 10:
            score += 10  
        
    return max(0, min(100, score))