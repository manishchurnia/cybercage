import os
from pathlib import Path
from dotenv import load_dotenv

# Resolve project root directory dynamically
BASE_DIR = Path(__file__).resolve().parent.parent

# Load environment variables from .env file
load_dotenv(BASE_DIR / ".env")

# Core runtime directories
UPLOADS_DIR = BASE_DIR / "uploads"
PROCESSED_DIR = BASE_DIR / "processed"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"

for directory in (UPLOADS_DIR, PROCESSED_DIR, REPORTS_DIR, LOGS_DIR):
    directory.mkdir(parents=True, exist_ok=True)

# File upload & validation constraints
ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}
MAX_UPLOAD_SIZE_MB = int(os.getenv("MAX_UPLOAD_SIZE_MB", "100"))
MAX_UPLOAD_SIZE_BYTES = MAX_UPLOAD_SIZE_MB * 1024 * 1024

# AI configuration (never hardcode API keys)
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
AI_ENABLED = os.getenv("AI_ENABLED", "true").lower() in ("true", "1", "yes")

# Logging configuration
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

# Configurable rule-based threat detection thresholds
DEFAULT_THRESHOLDS = {
    "port_scan_unique_ports": 15,
    "port_scan_window_sec": 60,
    "ddos_packets_per_sec": 500,
    "ddos_unique_sources": 20,
    "beaconing_min_connections": 6,
    "beaconing_interval_std_max": 2.0,
    "exfil_outbound_bytes": 10 * 1024 * 1024,  # 10 MB
    "exfil_outbound_ratio": 5.0,
    "dns_high_query_count": 100,
    "dns_long_domain_len": 50,
}


def is_ai_configured() -> bool:
    """Return True if AI is enabled and a non-placeholder API key is present."""
    return (
        AI_ENABLED
        and bool(GEMINI_API_KEY)
        and GEMINI_API_KEY != "your_gemini_api_key_here"
    )


from dotenv import dotenv_values as _dotenv_values

def get_gemini_api_key() -> str:
    env_path = BASE_DIR / ".env"
    vals = _dotenv_values(env_path) if env_path.exists() else {}
    return str(vals.get("GEMINI_API_KEY") or os.getenv("GEMINI_API_KEY", "")).strip()

def get_gemini_model() -> str:
    env_path = BASE_DIR / ".env"
    vals = _dotenv_values(env_path) if env_path.exists() else {}
    return str(vals.get("GEMINI_MODEL") or os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")).strip()

def is_ai_configured() -> bool:
    key = get_gemini_api_key()
    return bool(key) and key != "your_gemini_api_key_here"
