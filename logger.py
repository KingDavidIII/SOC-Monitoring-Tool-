import logging
import json
import os

# Always resolve config relative to this file
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")

# Load config safely
with open(CONFIG_PATH, "r", encoding="utf-8") as f:
    config = json.load(f)

# Log file path inside SOC folder
log_file = os.path.join(BASE_DIR, config.get("log_file", "soc_logs.txt"))

# Configure logging once
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    handlers=[
        logging.FileHandler(log_file, encoding="utf-8"),
        logging.StreamHandler()
    ]
)

def log_message(message, level="INFO"):
    level = level.upper()

    if level == "INFO":
        logging.info(message)
    elif level == "WARNING":
        logging.warning(message)
    elif level == "CRITICAL":
        logging.critical(message)
    elif level == "ERROR":
        logging.error(message)
    else:
        logging.info(message)