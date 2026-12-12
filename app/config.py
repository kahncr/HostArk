"""Application-wide constants, defaults, and cross-platform data paths."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "HostArk"
APP_SLUG = "hostark"
APP_VERSION = "1.0.0"
UNKNOWN_WHM_VERSION = "Unknown"
KEYRING_SERVICE_NAME = "com.hostark.credentials"

DEFAULT_WHM_PORT = 2087
DEFAULT_CPANEL_PORT = 2083
DEFAULT_SSH_PORT = 22
DEFAULT_CONCURRENCY = 1
MIN_CONCURRENCY = 1
MAX_CONCURRENCY = 8

DEFAULT_LANGUAGE = "tr"
SUPPORTED_LANGUAGES = ("tr", "en")

DEFAULT_SITE_DELAY_SECONDS = 2
MIN_SITE_DELAY_SECONDS = 0
MAX_SITE_DELAY_SECONDS = 30
DB_QUERY_CONCURRENCY = 2
DB_QUERY_PACE_SECONDS = 0.15

DEFAULT_HTTP_TIMEOUT = 60.0
DEFAULT_COMPRESS_TIMEOUT = 900.0
DEFAULT_DOWNLOAD_TIMEOUT = 1800.0
DEFAULT_RETRY_COUNT = 3
DEFAULT_RETRY_BACKOFF_SECONDS = 3.0
DOWNLOAD_CHUNK_SIZE = 65536  # 64 KiB streaming chunks

# Full cPanel Account Backup defaults
FULL_BACKUP_POLL_INTERVAL_SECONDS = 5.0
FULL_BACKUP_STABILITY_SECONDS = 5.0
FULL_BACKUP_GENERATION_TIMEOUT_SECONDS = 3600.0
FULL_BACKUP_SPACE_SAFETY_MULTIPLIER = 1.15
FULL_BACKUP_MIN_FREE_BYTES = 50 * 1024 * 1024  # 50 MiB minimum headroom
FULL_BACKUP_MAX_SERVER_PARTITION_PCT = 92.0


def harden_directory_permissions(path: Path) -> None:
    """Restrict directory permissions to owner-only (0700) on POSIX platforms."""
    if os.name == "posix" and path.exists():
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def harden_file_permissions(path: Path) -> None:
    """Restrict sensitive file permissions to owner read/write (0600) on POSIX platforms."""
    if os.name == "posix" and path.exists():
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def get_app_data_dir() -> Path:
    """Return a platform-appropriate writable directory for config & SQLite DB."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        path = base / "HostArk"
    elif sys.platform == "darwin":
        path = Path.home() / "Library" / "Application Support" / "HostArk"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
        path = base / APP_SLUG
    path.mkdir(parents=True, exist_ok=True)
    harden_directory_permissions(path)
    return path


def get_default_backup_dir() -> Path:
    """Return the default Backups directory path."""
    path = Path.home() / "Backups"
    return path


def get_database_path() -> Path:
    """Return the path to the SQLite history and configuration database."""
    return get_app_data_dir() / "history.db"


def get_known_hosts_path() -> Path:
    """Return the path to the SSH known_hosts file managed by the app."""
    return get_app_data_dir() / "known_hosts"
