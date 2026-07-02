import os
import yaml
from utils.logger import get_logger
#from config import PLAYBOOK_DIR as ENV_PLAYBOOK_DIR
import config

logger = get_logger(__name__)

def load_playbook(alert_type: str) -> str:
    """
    Safely loads procedural instructions for a given alert type from YAML files.
    Ensures absolute resilience against file corruption, layout changes, and missing keys.
    """
    ENV_PLAYBOOK_DIR = config.PLAYBOOK_DIR
    # 1. Absolute bare-minimum fallback string to protect system prompt integrity
    CRITICAL_FALLBACK = (
        "1. Analyze the provided alert telemetry.\n"
        "2. Leverage available tools to investigate entities.\n"
        "3. Provide a structured triage assessment and mitigation plan."
    )

    # 2. Input Sanitization: Strip path traversal attempts down to flat filenames
    clean_alert_type = os.path.basename(alert_type).replace("..", "")
    
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    DEFAULT_PLAYBOOK_DIR = os.path.join(BASE_DIR, "..", "..", "data", "playbooks")
    PLAYBOOK_DIR = ENV_PLAYBOOK_DIR or DEFAULT_PLAYBOOK_DIR
    
    file_path = os.path.join(PLAYBOOK_DIR, f"{clean_alert_type}.yaml")
    fallback_path = os.path.join(PLAYBOOK_DIR, "global_default.yaml")

    # 3. Safe Loading Strategy using a Helper function
    instructions = _read_and_parse_playbook(file_path)
    if instructions:
        return instructions

    # 4. First Fallback Layer: Load global default
    logger.warning("No valid specific playbook found for '%s'. Attempting global default.", clean_alert_type)
    instructions = _read_and_parse_playbook(fallback_path)
    if instructions:
        return instructions

    # 5. Ultimate Defensive Failure Boundary
    logger.error("Critical Failure: Both specific and global playbooks are missing or corrupted. Deploying static string fallback.")
    return CRITICAL_FALLBACK


def _read_and_parse_playbook(file_path: str) -> str:
    """Helper function to isolate file reads, syntax parsing, and structural verification."""
    if not os.path.exists(file_path):
        return ""

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        # Defensive Check: Verify the YAML file actually parsed into a dictionary structure
        if not isinstance(data, dict):
            logger.error("Playbook structural corruption: File %s parsed as %s instead of dict.", file_path, type(data).__name__)
            return ""

        logger.info("Successfully loaded playbook metadata: %s", data.get("name", "Unnamed Playbook"))
        
        # Pull instructions, enforcing a fallback if the key is missing or entirely blank
        instructions = data.get("instructions")
        if instructions and isinstance(instructions, str) and instructions.strip():
            return instructions.strip()
            
        logger.warning("Playbook file '%s' has an empty or missing 'instructions' block.", file_path)
        return ""

    except yaml.YAMLError as ye:
        logger.error("YAML Parsing Syntax Error in playbook file %s: %s", file_path, str(ye))
        return ""
    except Exception as e:
        logger.error("Unexpected runtime OS exception reading playbook file %s: %s", file_path, str(e))
        return ""