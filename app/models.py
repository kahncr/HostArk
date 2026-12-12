"""Domain models for HostArk."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from app.config import UNKNOWN_WHM_VERSION


class TransportMode(str, Enum):
    """Backup transport strategy."""

    API = "api"
    SSH = "ssh"
    AUTO = "auto"


class BackupStatus(str, Enum):
    """Lifecycle status of a single site backup job."""

    IDLE = "Hazır"
    QUEUED = "Sırada"
    RUNNING = "Yedekleniyor"
    VERIFYING = "Doğrulanıyor"
    CLEANING = "Temizleniyor"
    COMPLETED = "Tamamlandı"
    FAILED = "Başarısız"
    CANCELLED = "İptal Edildi"


class BackupMode(str, Enum):
    """Backup mode selection (default: Website Backup)."""

    WEBSITE = "website"
    FULL_ACCOUNT = "full_account"


@dataclass
class BackupScope:
    """Backup mode and scope selection (default: Website Backup — public_html + SQL)."""

    include_public_html: bool = True
    include_databases: bool = True
    compress_sql: bool = False  # Optional .sql.gz compression; OFF by default
    mode: BackupMode = BackupMode.WEBSITE

    def is_valid(self) -> bool:
        if self.mode == BackupMode.FULL_ACCOUNT:
            return True
        return self.include_public_html or self.include_databases

    @property
    def label(self) -> str:
        if self.mode == BackupMode.FULL_ACCOUNT:
            return "Full Account Backup (.tar.gz)"
        sql_tag = "SQL (.sql.gz)" if self.compress_sql else "SQL"
        if self.include_public_html and self.include_databases:
            return f"public_html + {sql_tag}"
        if self.include_public_html:
            return "Yalnızca public_html"
        if self.include_databases:
            return f"Yalnızca {sql_tag}"
        return "Seçilmedi"


@dataclass
class ServerConfig:
    """Saved WHM server configuration (secrets stored separately in OS keyring)."""

    id: int | None
    name: str
    host: str
    whm_port: int = 2087
    cpanel_port: int = 2083
    username: str = "root"
    transport_mode: TransportMode = TransportMode.API
    ca_bundle_path: str = ""
    # Optional authorized SSH configuration (secrets stored in keyring)
    ssh_enabled: bool = False
    ssh_host: str = ""
    ssh_port: int = 22
    ssh_username: str = ""
    ssh_key_path: str = ""
    ssh_use_password: bool = False
    # Cached server metadata from last successful test
    detected_role: str = ""
    whm_version: str = ""
    last_tested_at: str = ""

    @property
    def effective_ssh_host(self) -> str:
        return (self.ssh_host or self.host).strip()

    @property
    def effective_ssh_username(self) -> str:
        return (self.ssh_username or self.username).strip()

    @property
    def keyring_token_key(self) -> str:
        return f"server:{self.id}:whm_api_token"

    @property
    def keyring_ssh_secret_key(self) -> str:
        return f"server:{self.id}:ssh_secret"


@dataclass
class PrivilegeInfo:
    """Detected WHM account privilege matrix from WHM API 1 `myprivs`."""

    username: str
    is_root: bool
    role_label: str  # "Root" or "Reseller"
    privileges: dict[str, bool] = field(default_factory=dict)
    whm_version: str = UNKNOWN_WHM_VERSION
    hostname: str = ""
    missing_required_acls: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def can_list_accounts(self) -> bool:
        return self.is_root or self.privileges.get("list-accts", False)

    @property
    def can_run_cpanel_api(self) -> bool:
        return self.is_root or self.privileges.get("cpanel-api", False)

    @property
    def can_create_user_session(self) -> bool:
        return self.is_root or self.privileges.get("create-user-session", False)

    @property
    def can_query_mysql_info(self) -> bool:
        return self.is_root or self.privileges.get("mysql-info", False)


@dataclass
class SiteInfo:
    """Represents a single accessible cPanel account / primary website."""

    domain: str
    username: str
    disk_used: str = "0M"
    disk_used_mb: float = 0.0
    disk_limit: str = "unlimited"
    owner: str = ""
    partition: str = "home"
    plan: str = ""
    suspended: bool = False
    databases: list[str] = field(default_factory=list)
    database_count: int = 0
    database_query_error: str = ""
    last_backup_at: str = ""
    status: BackupStatus = BackupStatus.IDLE
    progress: int = 0
    status_detail: str = ""

    @property
    def home_dir_guess(self) -> str:
        part = self.partition.strip("/") or "home"
        return f"/{part}/{self.username}"


@dataclass
class SiteBackupResult:
    """Result of backing up a single cPanel site."""

    site: SiteInfo
    status: BackupStatus
    backup_mode: BackupMode = BackupMode.WEBSITE
    backup_dir: str = ""
    public_html_zip: str = ""
    public_html_size: int = 0
    sql_files: list[str] = field(default_factory=list)
    sql_total_size: int = 0
    databases: list[str] = field(default_factory=list)
    full_backup_archive: str = ""
    full_backup_size: int = 0
    remote_archive_cleaned: bool = False
    total_bytes: int = 0
    checksum_file: str = ""
    manifest_file: str = ""
    restore_guide_file: str = ""
    started_at: str = ""
    finished_at: str = ""
    duration_seconds: float = 0.0
    transport_used: str = ""
    whm_version: str = UNKNOWN_WHM_VERSION
    error_message: str = ""
    warnings: list[str] = field(default_factory=list)
    verified: bool = False


@dataclass
class BackupProgressEvent:
    """Progress snapshot emitted by the backup engine to the UI."""

    domain: str
    username: str
    status: BackupStatus
    site_progress: int  # 0..100
    detail: str = ""
    bytes_delta: int = 0
    total_downloaded_bytes: int = 0
    speed_bps: float = 0.0
    eta_seconds: float | None = None
    completed_count: int = 0
    failed_count: int = 0
    total_count: int = 0
    overall_progress: int = 0  # 0..100


@dataclass
class BackupHistoryRecord:
    """Row from SQLite `site_backups` history table."""

    id: int
    run_id: int
    server_id: int
    server_name: str
    domain: str
    username: str
    scope: str
    status: str
    backup_path: str
    bytes_downloaded: int
    database_count: int
    started_at: str
    finished_at: str
    duration_seconds: float
    error_message: str
    whm_version: str = UNKNOWN_WHM_VERSION
    extra: dict[str, Any] = field(default_factory=dict)
