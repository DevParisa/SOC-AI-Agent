# config.py
import os
from dotenv import load_dotenv

load_dotenv()

# --- Security/Credentials ---
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
if not OPENAI_API_KEY:
    raise ValueError("CRITICAL: OPENAI_API_KEY environment variable is missing.")

# --- LLM Settings ---
# Default to a cheaper/faster model locally if not specified
AGENT_MODEL = os.getenv("AGENT_MODEL", "gpt-4o-mini")

# Environment variables are always strings; cast to int with a safety fallback
try:
    AGENT_MAX_ITERATIONS = int(os.getenv("AGENT_MAX_ITERATIONS", "5"))
except ValueError:
    AGENT_MAX_ITERATIONS = 5

# --- Infrastructure Settings ---
AGENT_LOG_FILE = os.getenv("AGENT_LOG_FILE", "app.log")
AGENT_LOG_LEVEL = os.getenv("AGENT_LOG_LEVEL", "DEBUG")


PLAYBOOK_DIR = os.getenv("PLAYBOOK_DIR", None)

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")


LOGS_PATH = os.getenv("LOGS_PATH", None)
TARGET_TIMEZONE=os.getenv("TARGET_TIMEZONE", "America/New_York")