"""
config.py - central configuration for the Ransomware-Resilient Recovery System.

Every value can be overridden with an environment variable or a `.env` file
(see .env.example).  Nothing secret is hard-coded: the S3 credentials come from
the environment and the encryption key lives in a 0600 key file.
"""
from __future__ import annotations

import os
from pathlib import Path

try:  # python-dotenv is optional but recommended
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:  # pragma: no cover
    pass

BASE_DIR = Path(__file__).resolve().parent


def _get(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _path(name: str, default: Path) -> Path:
    return Path(_get(name, str(default))).expanduser().resolve()


# --------------------------------------------------------------------------- #
# Local paths
# --------------------------------------------------------------------------- #
WATCH_DIR = _path("WATCH_DIR", BASE_DIR / "demo_data")          # directory we protect
STATE_DIR = _path("STATE_DIR", BASE_DIR / "state")              # must NOT be inside WATCH_DIR
KEY_FILE = _path("KEY_FILE", STATE_DIR / "master.key")          # AES master key (keep an offline copy!)
BASELINE_FILE = STATE_DIR / "baseline.json"                     # known-good hashes + entropy
INCIDENT_FILE = STATE_DIR / "incident.json"                     # exists only while an attack is unresolved
INCIDENT_HISTORY_DIR = STATE_DIR / "incident_history"
QUARANTINE_DIR = STATE_DIR / "quarantine"                       # copies of suspicious files (evidence)
EVIDENCE_DIR = STATE_DIR / "evidence"                           # encrypted files moved aside by recover.py
SNAPSHOT_LOG = STATE_DIR / "snapshots.json"                     # local log of snapshots taken
BLOB_INDEX_FILE = STATE_DIR / "blob_index.json"                 # dedup index: blob_id -> version/checksum
LOG_FILE = STATE_DIR / "monitor.log"

# --------------------------------------------------------------------------- #
# S3 / MinIO
# --------------------------------------------------------------------------- #
S3_ENDPOINT_URL = _get("S3_ENDPOINT_URL", "http://localhost:9000") or None   # empty => real AWS
S3_BUCKET = _get("S3_BUCKET", "rrds-immutable-backups")
S3_REGION = _get("S3_REGION", "us-east-1")
S3_ACCESS_KEY = os.environ.get("AWS_ACCESS_KEY_ID") or ("minioadmin" if S3_ENDPOINT_URL else None)
S3_SECRET_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY") or ("minioadmin" if S3_ENDPOINT_URL else None)

LOCK_MODE = _get("OBJECT_LOCK_MODE", "GOVERNANCE").upper()      # GOVERNANCE | COMPLIANCE
RETENTION_DAYS = int(_get("RETENTION_DAYS", "1"))
MAX_FILE_BYTES = int(_get("MAX_FILE_MB", "256")) * 1024 * 1024  # files above this are skipped (demo is in-memory)

# --------------------------------------------------------------------------- #
# Detection tuning
# --------------------------------------------------------------------------- #
SAMPLE_BYTES = 128 * 1024                                        # bytes sampled for entropy
MIN_BYTES = 1024                                                 # smaller files give unreliable entropy
ENTROPY_THRESHOLD = float(_get("ENTROPY_THRESHOLD", "7.2"))     # bits/byte; encrypted data ~7.9+
ENTROPY_JUMP = float(_get("ENTROPY_JUMP", "2.0"))               # rise vs. known-good version
WINDOW_SECONDS = float(_get("WINDOW_SECONDS", "10"))
FILE_THRESHOLD = int(_get("FILE_THRESHOLD", "5"))               # N suspicious files in window => attack
BACKUP_INTERVAL = float(_get("BACKUP_INTERVAL", "30"))          # seconds between auto-snapshots

# Formats that are naturally high-entropy: only suspicious if they were low-entropy before.
COMPRESSED_EXT = {
    ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".jpg", ".jpeg", ".png", ".gif", ".webp",
    ".mp3", ".mp4", ".mkv", ".mov", ".avi", ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".enc",
}
# Typical ransomware suffixes (extend with your threat intel).
RANSOM_EXT = {
    ".locked", ".encrypted", ".crypt", ".crypted", ".enc_locked", ".ransom", ".wncry",
    ".lockbit", ".cerber", ".zepto", ".locky", ".pay2key", ".rrds_sim",
}
TEMP_EXT = {".tmp", ".swp", ".swx", ".part", ".crdownload"}

# --------------------------------------------------------------------------- #
# Response policy
# --------------------------------------------------------------------------- #

# --------------------------------------------------------------------------- #
# Response policy
# --------------------------------------------------------------------------- #

# Safe testing mode: detect and alert only.
# No automatic process suspension or termination.
RESPONSE_ACTION = "alert"

# Disable automatic lockdown during development and testing.
LOCKDOWN = False

# Optional alert webhook.
ALERT_WEBHOOK_URL = _get("ALERT_WEBHOOK_URL", "")

# Processes that must never be targeted by automated response.
PROCESS_ALLOWLIST = {
    "systemd",
    "init",
    "launchd",
    "sshd",
    "bash",
    "zsh",
    "sh",
    "fish",
    "dash",
    "tmux",
    "screen",
    "login",
    "cmd.exe",
    "powershell.exe",
    "explorer.exe",
    "finder",
    "windowserver",
    "gnome-shell",
    "code",
    "pycharm",
    "terminal",
    "iterm2",
    "gnome-terminal",
    "konsole",
}
RESPONSE_ACTION = _get("RESPONSE_ACTION", "suspend").lower()
LOCKDOWN = _get("LOCKDOWN", "true").lower() in ("1", "true", "yes")
RESPONSE_ACTION = "alert"
LOCKDOWN = False



def ensure_dirs() -> None:
    """Create state directories (0700) - they hold the key and evidence."""
    for d in (STATE_DIR, QUARANTINE_DIR, EVIDENCE_DIR, INCIDENT_HISTORY_DIR):
        d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(STATE_DIR, 0o700)
    except OSError:
        pass
    if str(STATE_DIR).startswith(str(WATCH_DIR) + os.sep):
        raise SystemExit("STATE_DIR must not be inside WATCH_DIR.")

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env")
