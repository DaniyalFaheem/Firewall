import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent


class Config:
    APP_NAME = "Offline Firewall"
    HOST = "0.0.0.0"
    PORT = 8000
    DEBUG = False
    SECRET_KEY = os.getenv("FIREWALL_SECRET_KEY", "offline-firewall-secret")

    DB_PATH = str(BASE_DIR / "firewall.db")
    LOG_DIR = BASE_DIR / "logs"

    THREAT_DB_DIR = BASE_DIR / "database"
    MALICIOUS_IPS_FILE = THREAT_DB_DIR / "malicious_ips.json"
    THREAT_PATTERNS_FILE = THREAT_DB_DIR / "threat_patterns.json"
    PORT_PROFILES_FILE = THREAT_DB_DIR / "port_profiles.json"

    MAX_RECENT_PACKETS = 500
    MAX_ALERTS = 500
