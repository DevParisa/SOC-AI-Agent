import json
import os
from datetime import datetime, timedelta, timezone
import config
from utils.logger import get_logger


logger = get_logger(__name__)


def query_logs(query: str, time_window_hours: int = 24, log_type: str = "all") -> dict:
    """
    Searches historical telemetry logs for a specific query string.
    Filters entries by relative time windows and log categories.
    
    Returns a standardized dictionary contract.
    """
    ENV_LOGS_PATH = config.LOGS_PATH  # reads current value, not cached import
    
    logger.info("Initiating log query for term '%s' (Scope: %s, Window: %dh)", query, log_type, time_window_hours)

    # Standardized Contract Default State
    contract_fallback = {
        "total_matches": 0,
        "log_type_scoped": log_type,
        "results": [],
        "error": None
    }
    
    # Explicitly coerce LLM types to avoid TypeErrors
    try:
        time_window_hours = int(time_window_hours)
    except (ValueError, TypeError):
        logger.error("LLM passed invalid non-integer time_window_hours: %s", time_window_hours)
        contract_fallback["error"] = "Invalid time_window_hours parameter type. Must be an integer."
        return contract_fallback
    
    # Restrict unhandled log types explicitly 
    ALLOWED_LOG_TYPES = {"all", "authentication", "firewall"}
    if log_type not in ALLOWED_LOG_TYPES:
        logger.warning("LLM requested unsupported log scope: %s", log_type)
        contract_fallback["error"] = f"Unsupported log_type scope. Must be one of {ALLOWED_LOG_TYPES}"
        return contract_fallback
    
    # Safety Check: Verify file path exists
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    DEFAULT_LOGS_PATH = os.path.join(BASE_DIR, "..", "..", "data")
    LOGS_PATH = ENV_LOGS_PATH or DEFAULT_LOGS_PATH
    file_path = os.path.join(LOGS_PATH, "logs.json")
    if not os.path.exists(file_path):
        error_msg = f"Log database path not found at configuration destination: {file_path}"
        logger.error(error_msg)
        contract_fallback["error"] = error_msg
        return contract_fallback

    try:
        # Read the flat-file database
        with open(file_path, "r") as f:
            all_logs = json.load(f)

        # Establish UTC time boundaries
        current_time = datetime.now(timezone.utc)
        cutoff_time = current_time - timedelta(hours=time_window_hours)
        
        filtered_results = []
        query_lower = query.lower()

        # Execute Multi-Vector Filtering Logic
        for entry in all_logs:
            # Defensive check: ensure the log entry is actually a dictionary
            if not isinstance(entry, dict):
                continue
            
            # Filter by log_type category mapping
            if log_type != "all" and entry.get("log_type") != log_type:
                continue

            # Filter by time window (Convert ISO string to UTC-aware datetime)
            log_time_str = entry.get("timestamp", "")
            if not log_time_str or not isinstance(log_time_str, str):
                continue
            
            try:
                # Handle 'Z' suffix safely and parse
                clean_timestamp = log_time_str.replace("Z", "+00:00")
                log_time = datetime.fromisoformat(clean_timestamp)
            
                if log_time < cutoff_time:
                    continue  # Discard records that are too old
            except ValueError:
                logger.warning("Skipping corrupted log entry timestamp string: %s", log_time_str)
                continue # Skip just this bad log, don't crash the whole tool!
            
            # Secure the text matching containment check
            # Guard against None values converting to the text string "none"
            # Filter by generic search query match (Scans values of all fields)
            sanitized_values = []
            for val in entry.values():
                if val is not None:
                    sanitized_values.append(str(val).lower())
                    
            entry_values_string = " ".join(sanitized_values)
            if query_lower not in entry_values_string:
                continue

            # If all validations pass, append record
            filtered_results.append({
                "timestamp": entry.get("timestamp"),
                "event_id": entry.get("event_id"),
                "log_type": entry.get("log_type"),
                "user": entry.get("user"),
                "ip": entry.get("ip"),
                "status": entry.get("status"),
                "message": entry.get("message")
            })

        logger.info("Log search completed successfully. Found %d matches.", len(filtered_results))
        
        # Return the fully populated contract
        return {
            "total_matches": len(filtered_results),
            "log_type_scoped": log_type,
            "results": filtered_results,
            "error": None
        }

    except Exception as e:
        logger.error("An unhandled exception occurred during log parsing execution: %s", str(e), exc_info=True)
        contract_fallback["error"] = f"Runtime internal tool error: {str(e)}"
        return contract_fallback