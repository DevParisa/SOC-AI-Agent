
import requests
from utils.logger import get_logger
import config
import ipaddress

logger = get_logger(__name__)

def check_ip_reputation(ip_address: str) -> dict:
    ABUSEIPDB_API_KEY = config.ABUSEIPDB_API_KEY
    """Queries threat intelligence with strict error isolation and a safe default fallback."""
    if not ip_address:
        logger.warning("ip_address cannot be empty")
        return {
            "ip": ip_address,
            "is_malicious": None,
            "risk_score": None,
            "context": "Empty IP address. Skipping threat intelligence lookup.",
            "source": "Input Validation"
        }
    
    try:
        ipaddress.ip_address(ip_address)
    except ValueError:
        logger.warning("Invalid IP address.")
        return {
            "ip": ip_address,
            "is_malicious": False,
            "risk_score": 0,
            "context": "Invalid IP address format. Skipping threat intelligence lookup.",
            "source": "Input Validation"
        }
    
    # Define the Safe Default Contract up front
    fallback_response = {
        "ip": ip_address,
        "is_malicious": None,
        "risk_score": None,
        "context": "Threat intelligence service unavailable. Reputation is UNKNOWN.",
        "source": "AbuseIPDB (Fallback)"
    }
    
    if not ABUSEIPDB_API_KEY:
        logger.critical("ABUSEIPDB_API_KEY not configured")
        return fallback_response
    
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Accept": "application/json",
        "Key": ABUSEIPDB_API_KEY  # Dynamically loaded from .env
    }
    params = {"ipAddress": ip_address, "maxAgeInDays": "90"}
    
    try:
        # Enforce a strict, short timeout so the agent doesn't hang forever
        response = requests.get(url, headers=headers, params=params, timeout=3.5)
        
        if response.status_code == 200:
            data = response.json()["data"]
            score = data.get("abuseConfidenceScore", 0)
            
            # Translate vendor payload into the universal application contract
            return {
                "ip": ip_address,
                "is_malicious": score >= 50,  # Explicit boolean threshold
                "risk_score": score,
                "context": f"Country: {data.get('countryCode')}, Usage: {data.get('usageType')}",
                "source": "AbuseIPDB"
            }
            
        # Log HTTP errors (401 Unauthorized, 429 Rate Limited, etc.) loudly for engineers
        logger.error("Threat Intel API returned status code %s", response.status_code)
        return fallback_response

    except requests.exceptions.RequestException as e:
        # Catch network drops, DNS failures, or timeouts smoothly
        logger.error("Threat Intel API connectivity failure: %s", str(e), exc_info=True)
        return fallback_response
    except Exception as e:
        logger.error("Unexpected error: %s", str(e), exc_info=True)
        return fallback_response
    
    
   