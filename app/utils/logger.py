import logging
import sys
from logging.handlers import RotatingFileHandler
from config import AGENT_LOG_FILE, AGENT_LOG_LEVEL

# Define standard formats
LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

def get_logger(name):
    logger = logging.getLogger(name)
    
    # Set the internal logger level to DEBUG so it passes all records down.
    # If this is set to INFO, DEBUG messages will never even reach the handlers.
    logger.setLevel(logging.getLevelName(AGENT_LOG_LEVEL))
    
    # Prevent logs from bubbling up to the root logger (avoids duplicate outputs)
    logger.propagate = False

    # Check if handlers already exist to avoid adding them twice on re-imports
    if not logger.handlers:
        formatter = logging.Formatter(fmt=LOG_FORMAT, datefmt=DATE_FORMAT)
        
        # --- File Handler (Deep Forensics) ---
        # Using RotatingFileHandler instead of standard FileHandler so it doesn't grow infinitely
        file_handler = RotatingFileHandler(
            filename=AGENT_LOG_FILE, 
            mode="a", 
            maxBytes=5_000_000,  # 5 MB
            backupCount=3
        )
        file_handler.setLevel(logging.DEBUG)  # File gets everything
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        
        # --- Console Handler (High-Level Visibility) ---
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(logging.INFO)  # Console hides DEBUG noise
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
        
    return logger