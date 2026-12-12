"""Thread-safe SQLite repository for server configs, backup runs, and site history.

IMPORTANT: Secrets (WHM API tokens, SSH passwords/passphrases) are NEVER stored
in this database. They reside exclusively in the OS keyring (`CredentialStore`).
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from app.config import UNKNOWN_WHM_VERSION, get_database_path, harden_file_permissions
from app.models import (
    BackupHistoryRecord,
    BackupStatus,
    ServerConfig,
    SiteBackupResult,
    TransportMode,
)
from app.security.validators import normalize_whm_version


def _local_now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class DatabaseRepository:
    """Thread-safe SQLite storage manager."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or get_database_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._harden_db_files()

    def _harden_db_files(self) -> None:
        for suffix in ("", "-wal", "-shm"):
            harden_file_permissions(Path(f"{self.db_path}{suffix}"))

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS servers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    host TEXT NOT NULL,
                    whm_port INTEGER NOT NULL DEFAULT 2087,
                    cpanel_port INTEGER NOT NULL DEFAULT 2083,
                    username TEXT NOT NULL,
                    transport_mode TEXT NOT NULL DEFAULT 'api',
                    ca_bundle_path TEXT NOT NULL DEFAULT '',
                    ssh_enabled INTEGER NOT NULL DEFAULT 0,
                    ssh_host TEXT NOT NULL DEFAULT '',
                    ssh_port INTEGER NOT NULL DEFAULT 22,
                    ssh_username TEXT NOT NULL DEFAULT '',
                    ssh_key_path TEXT NOT NULL DEFAULT '',
                    ssh_use_password INTEGER NOT NULL DEFAULT 0,
                    detected_role TEXT NOT NULL DEFAULT '',
                    whm_version TEXT NOT NULL DEFAULT '',
                    last_tested_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS backup_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    server_id INTEGER,
                    server_name TEXT NOT NULL,
                    whm_version TEXT NOT NULL DEFAULT 'Unknown',
                    scope TEXT NOT NULL,
                    concurrency INTEGER NOT NULL DEFAULT 1,
                    target_dir TEXT NOT NULL,
                    total_sites INTEGER NOT NULL DEFAULT 0,
                    completed_sites INTEGER NOT NULL DEFAULT 0,
                    failed_sites INTEGER NOT NULL DEFAULT 0,
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE SET NULL
                );

                CREATE TABLE IF NOT EXISTS site_backups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id INTEGER NOT NULL,
                    server_id INTEGER,
                    server_name TEXT NOT NULL,
                    whm_version TEXT NOT NULL DEFAULT 'Unknown',
                    domain TEXT NOT NULL,
                    username TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    status TEXT NOT NULL,
                    backup_path TEXT NOT NULL DEFAULT '',
                    bytes_downloaded INTEGER NOT NULL DEFAULT 0,
                    database_count INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL DEFAULT '',
                    duration_seconds REAL NOT NULL DEFAULT 0.0,
                    error_message TEXT NOT NULL DEFAULT '',
                    extra_json TEXT NOT NULL DEFAULT '{}',
                    FOREIGN KEY (run_id) REFERENCES backup_runs(id) ON DELETE CASCADE,
                    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE SET NULL
                );

                CREATE INDEX IF NOT EXISTS idx_site_backups_lookup
                    ON site_backups (server_id, domain, status, finished_at DESC);

                CREATE INDEX IF NOT EXISTS idx_site_backups_domain
                    ON site_backups (domain, finished_at DESC);

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            self._migrate_schema(cur)
            self._conn.commit()

    @staticmethod
    def _migrate_schema(cur: sqlite3.Cursor) -> None:
        """Add `whm_version` column cleanly when opening pre-existing SQLite databases."""
        for table in ("backup_runs", "site_backups"):
            cols = {row["name"] for row in cur.execute(f"PRAGMA table_info({table})").fetchall()}
            if "whm_version" not in cols:
                cur.execute(
                    f"ALTER TABLE {table} ADD COLUMN whm_version TEXT NOT NULL DEFAULT 'Unknown'"
                )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------
    def get_setting(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )
            self._conn.commit()

    # ------------------------------------------------------------------
    # Servers
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_server(row: sqlite3.Row) -> ServerConfig:
        try:
            mode = TransportMode(row["transport_mode"])
        except ValueError:
            mode = TransportMode.API
        return ServerConfig(
            id=int(row["id"]),
            name=row["name"],
            host=row["host"],
            whm_port=int(row["whm_port"]),
            cpanel_port=int(row["cpanel_port"]),
            username=row["username"],
            transport_mode=mode,
            ca_bundle_path=row["ca_bundle_path"] or "",
            ssh_enabled=bool(row["ssh_enabled"]),
            ssh_host=row["ssh_host"] or "",
            ssh_port=int(row["ssh_port"]),
            ssh_username=row["ssh_username"] or "",
            ssh_key_path=row["ssh_key_path"] or "",
            ssh_use_password=bool(row["ssh_use_password"]),
            detected_role=row["detected_role"] or "",
            whm_version=row["whm_version"] or "",
            last_tested_at=row["last_tested_at"] or "",
        )

    def list_servers(self) -> list[ServerConfig]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM servers ORDER BY name COLLATE NOCASE ASC").fetchall()
            return [self._row_to_server(r) for r in rows]

    def get_server(self, server_id: int) -> ServerConfig | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM servers WHERE id = ?", (server_id,)).fetchone()
            return self._row_to_server(row) if row else None

    def save_server(self, server: ServerConfig) -> ServerConfig:
        now = _local_now_str()
        with self._lock:
            if server.id is None:
                cur = self._conn.execute(
                    """
                    INSERT INTO servers (
                        name, host, whm_port, cpanel_port, username,
                        transport_mode, ca_bundle_path,
                        ssh_enabled, ssh_host, ssh_port, ssh_username, ssh_key_path, ssh_use_password,
                        detected_role, whm_version, last_tested_at,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        server.name,
                        server.host,
                        server.whm_port,
                        server.cpanel_port,
                        server.username,
                        server.transport_mode.value,
                        server.ca_bundle_path,
                        int(server.ssh_enabled),
                        server.ssh_host,
                        server.ssh_port,
                        server.ssh_username,
                        server.ssh_key_path,
                        int(server.ssh_use_password),
                        server.detected_role,
                        server.whm_version,
                        server.last_tested_at,
                        now,
                        now,
                    ),
                )
                server.id = int(cur.lastrowid)
            else:
                self._conn.execute(
                    """
                    UPDATE servers SET
                        name = ?, host = ?, whm_port = ?, cpanel_port = ?, username = ?,
                        transport_mode = ?, ca_bundle_path = ?,
                        ssh_enabled = ?, ssh_host = ?, ssh_port = ?, ssh_username = ?, ssh_key_path = ?,
                        ssh_use_password = ?, detected_role = ?, whm_version = ?, last_tested_at = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        server.name,
                        server.host,
                        server.whm_port,
                        server.cpanel_port,
                        server.username,
                        server.transport_mode.value,
                        server.ca_bundle_path,
                        int(server.ssh_enabled),
                        server.ssh_host,
                        server.ssh_port,
                        server.ssh_username,
                        server.ssh_key_path,
                        int(server.ssh_use_password),
                        server.detected_role,
                        server.whm_version,
                        server.last_tested_at,
                        now,
                        server.id,
                    ),
                )
            self._conn.commit()
            return server

    def delete_server(self, server_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM servers WHERE id = ?", (server_id,))
            self._conn.commit()

    def update_server_test_info(self, server_id: int, role: str, whm_version: str) -> None:
        now = _local_now_str()
        ver = normalize_whm_version(whm_version)
        with self._lock:
            self._conn.execute(
                "UPDATE servers SET detected_role = ?, whm_version = ?, last_tested_at = ?, updated_at = ? WHERE id = ?",
                (role, ver, now, now, server_id),
            )
            self._conn.commit()

    def update_server_version(self, server_id: int, whm_version: str) -> None:
        now = _local_now_str()
        ver = normalize_whm_version(whm_version)
        with self._lock:
            self._conn.execute(
                "UPDATE servers SET whm_version = ?, updated_at = ? WHERE id = ? AND (? != ? OR whm_version = '')",
                (ver, now, server_id, ver, UNKNOWN_WHM_VERSION),
            )
            self._conn.commit()

    # ------------------------------------------------------------------
    # Backup Runs & Site History
    # ------------------------------------------------------------------
    def create_backup_run(
        self,
        server_id: int | None,
        server_name: str,
        scope: str,
        concurrency: int,
        target_dir: str,
        total_sites: int,
        whm_version: str = UNKNOWN_WHM_VERSION,
    ) -> int:
        now = _local_now_str()
        ver = normalize_whm_version(whm_version)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO backup_runs (
                    server_id, server_name, whm_version, scope, concurrency, target_dir,
                    total_sites, status, started_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (server_id, server_name, ver, scope, concurrency, target_dir, total_sites, "Çalışıyor", now),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_backup_run(self, run_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM backup_runs WHERE id = ?", (int(run_id),)).fetchone()
            return dict(row) if row is not None else None

    def finish_backup_run(
        self,
        run_id: int,
        completed_sites: int,
        failed_sites: int,
        total_bytes: int,
        status: str,
    ) -> None:
        now = _local_now_str()
        with self._lock:
            self._conn.execute(
                """
                UPDATE backup_runs SET
                    completed_sites = ?,
                    failed_sites = ?,
                    total_bytes = ?,
                    status = ?,
                    finished_at = ?
                WHERE id = ?
                """,
                (completed_sites, failed_sites, total_bytes, status, now, run_id),
            )
            self._conn.commit()

    def record_site_backup(
        self,
        run_id: int,
        server_id: int | None,
        server_name: str,
        scope: str,
        result: SiteBackupResult,
    ) -> int:
        ver = normalize_whm_version(result.whm_version)
        extra: dict[str, Any] = {
            "whm_version": ver,
            "backup_mode": result.backup_mode.value,
            "public_html_zip": result.public_html_zip,
            "public_html_size": result.public_html_size,
            "sql_files": result.sql_files,
            "sql_total_size": result.sql_total_size,
            "full_backup_archive": result.full_backup_archive,
            "full_backup_size": result.full_backup_size,
            "remote_archive_cleaned": result.remote_archive_cleaned,
            "checksum_file": result.checksum_file,
            "manifest_file": result.manifest_file,
            "restore_guide_file": result.restore_guide_file,
            "transport_used": result.transport_used,
            "verified": result.verified,
            "warnings": result.warnings,
        }
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO site_backups (
                    run_id, server_id, server_name, whm_version, domain, username,
                    scope, status, backup_path, bytes_downloaded, database_count,
                    started_at, finished_at, duration_seconds, error_message, extra_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    server_id,
                    server_name,
                    ver,
                    result.site.domain,
                    result.site.username,
                    scope,
                    result.status.value,
                    result.backup_dir,
                    result.total_bytes,
                    len(result.sql_files),
                    result.started_at or _local_now_str(),
                    result.finished_at or _local_now_str(),
                    round(result.duration_seconds, 2),
                    result.error_message,
                    json.dumps(extra, ensure_ascii=False),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_last_successful_backups(self, server_id: int | None = None) -> dict[str, str]:
        """Return mapping of domain -> latest completed backup timestamp."""
        with self._lock:
            if server_id is not None:
                rows = self._conn.execute(
                    """
                    SELECT domain, MAX(finished_at) AS last_at
                    FROM site_backups
                    WHERE server_id = ? AND status = ?
                    GROUP BY domain
                    """,
                    (server_id, BackupStatus.COMPLETED.value),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT domain, MAX(finished_at) AS last_at
                    FROM site_backups
                    WHERE status = ?
                    GROUP BY domain
                    """,
                    (BackupStatus.COMPLETED.value,),
                ).fetchall()
            return {row["domain"]: (row["last_at"] or "") for row in rows}

    def list_history(
        self,
        limit: int = 250,
        server_id: int | None = None,
        search: str = "",
    ) -> list[BackupHistoryRecord]:
        query_text = search.strip()
        like = f"%{query_text}%" if query_text else ""
        lim = int(limit)

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM site_backups
                WHERE (? IS NULL OR server_id = ?)
                  AND (? = '' OR domain LIKE ? OR username LIKE ? OR status LIKE ? OR error_message LIKE ? OR whm_version LIKE ?)
                ORDER BY id DESC
                LIMIT ?
                """,
                (server_id, server_id, query_text, like, like, like, like, like, lim),
            ).fetchall()

        records: list[BackupHistoryRecord] = []
        for r in rows:
            try:
                extra = json.loads(r["extra_json"] or "{}")
            except json.JSONDecodeError:
                extra = {}
            col_ver = r["whm_version"] if "whm_version" in r.keys() else ""
            raw_ver = col_ver if (col_ver and col_ver != UNKNOWN_WHM_VERSION) else (extra.get("whm_version") or col_ver)
            records.append(
                BackupHistoryRecord(
                    id=int(r["id"]),
                    run_id=int(r["run_id"]),
                    server_id=int(r["server_id"]) if r["server_id"] is not None else 0,
                    server_name=r["server_name"],
                    domain=r["domain"],
                    username=r["username"],
                    scope=r["scope"],
                    status=r["status"],
                    backup_path=r["backup_path"],
                    bytes_downloaded=int(r["bytes_downloaded"]),
                    database_count=int(r["database_count"]),
                    started_at=r["started_at"],
                    finished_at=r["finished_at"],
                    duration_seconds=float(r["duration_seconds"]),
                    error_message=r["error_message"],
                    whm_version=normalize_whm_version(raw_ver),
                    extra=extra,
                )
            )
        return records
