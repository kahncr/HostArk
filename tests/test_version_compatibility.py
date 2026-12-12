from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import httpx
from PySide6.QtWidgets import QApplication

from app.api.whm_client import WHMClient
from app.config import UNKNOWN_WHM_VERSION
from app.engine.backup_engine import BackupEngine
from app.models import BackupMode, BackupScope, BackupStatus, ServerConfig, SiteInfo
from app.security.validators import normalize_whm_version
from app.storage.database import DatabaseRepository
from app.ui.history_dialog import HistoryDialog
from tests.test_backup_engine import _StubCPanelServer
from tests.test_full_backup import _StubFullBackupServer


def _wrap_whm_version(base_handler, version_payload=None, *, status_code: int = 200, exc: Exception | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/json-api/version":
            if exc is not None:
                raise exc
            if isinstance(version_payload, (bytes, str)) and status_code == 200:
                return httpx.Response(status_code, content=version_payload)
            return httpx.Response(status_code, json=version_payload if version_payload is not None else {})
        return base_handler(request)

    return handler


def test_whm_version_auto_detection_and_normalization() -> None:
    assert normalize_whm_version("11.134.0.78") == "11.134.0.78"
    assert normalize_whm_version(" 11.124.0.10 (build 0) ") == "11.124.0.10 (build 0)"
    assert normalize_whm_version(None) == UNKNOWN_WHM_VERSION
    assert normalize_whm_version("") == UNKNOWN_WHM_VERSION
    assert normalize_whm_version("unknown") == UNKNOWN_WHM_VERSION
    assert normalize_whm_version("Access denied") == UNKNOWN_WHM_VERSION
    assert normalize_whm_version({"version": "11.134.0.78"}) == UNKNOWN_WHM_VERSION
    assert normalize_whm_version("<html>500</html>") == UNKNOWN_WHM_VERSION
    assert normalize_whm_version("11.134.0.78\nevil") == UNKNOWN_WHM_VERSION

    srv = ServerConfig(id=1, name="Mock WHM", host="whm.example.com", username="reseller")

    def handler_nested(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/json-api/version":
            return httpx.Response(200, json={"metadata": {"result": 1}, "data": {"version": "11.134.0.78"}})
        if request.url.path == "/json-api/myprivs":
            return httpx.Response(
                200,
                json={"metadata": {"result": 1}, "data": {"privs": [{"all": 0, "list-accts": 1, "cpanel-api": 1}]}},
            )
        if request.url.path == "/json-api/gethostname":
            return httpx.Response(200, json={"metadata": {"result": 1}, "data": {"hostname": "whm.example.com"}})
        return httpx.Response(404)

    client = WHMClient(srv, "TOKEN_VERSION_OK", transport=httpx.MockTransport(handler_nested))
    assert client.get_whm_version() == "11.134.0.78"
    privs = client.get_privileges()
    assert privs.whm_version == "11.134.0.78"

    def handler_top_level(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/json-api/version":
            return httpx.Response(200, json={"version": "11.124.0.10"})
        return httpx.Response(404)

    client2 = WHMClient(srv, "TOKEN_VERSION_TOP", transport=httpx.MockTransport(handler_top_level))
    assert client2.get_whm_version() == "11.124.0.10"


def test_whm_version_detection_failure_falls_back_to_unknown_without_crashing() -> None:
    srv = ServerConfig(id=1, name="Unreliable WHM", host="whm.example.com", username="reseller")

    failure_responses = [
        httpx.Response(404, text="Not Found"),
        httpx.Response(500, json={"metadata": {"result": 0, "reason": "internal error"}}),
        httpx.Response(200, content=b"{invalid-json"),
        httpx.Response(200, json={"metadata": {"result": 1}, "data": ["unexpected-list"]}),
        httpx.Response(200, json={"metadata": {"result": 1}, "data": {"version": "Access denied"}}),
    ]

    for resp in failure_responses:
        def make_handler(r: httpx.Response):
            def handler(request: httpx.Request) -> httpx.Response:
                if request.url.path == "/json-api/version":
                    return r
                if request.url.path == "/json-api/myprivs":
                    return httpx.Response(
                        200,
                        json={"metadata": {"result": 1}, "data": {"privs": [{"all": 0, "list-accts": 1}]}},
                    )
                if request.url.path == "/json-api/gethostname":
                    return httpx.Response(200, json={"metadata": {"result": 1}, "data": {"hostname": "whm.example.com"}})
                return httpx.Response(404)

            return handler

        client = WHMClient(srv, "TOKEN_FAIL_VER", transport=httpx.MockTransport(make_handler(resp)))
        assert client.get_whm_version() == UNKNOWN_WHM_VERSION
        privs = client.get_privileges()
        assert privs.whm_version == UNKNOWN_WHM_VERSION

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/json-api/version":
            raise httpx.ConnectTimeout("timeout while reading version")
        return httpx.Response(404)

    timeout_client = WHMClient(srv, "TOKEN_TIMEOUT_VER", transport=httpx.MockTransport(timeout_handler))
    assert timeout_client.get_whm_version() == UNKNOWN_WHM_VERSION


def test_backup_engine_saves_detected_whm_version_to_history_and_manifest(tmp_path: Path) -> None:
    stub = _StubCPanelServer()
    db = DatabaseRepository(tmp_path / "compat.db")
    try:
        srv = db.save_server(ServerConfig(id=None, name="WHM 134 Mock", host="whm.example.com", username="reseller"))
        engine = BackupEngine(
            server=srv,
            api_token="TOKEN_COMPAT_134",
            db=db,
            max_retries=1,
            whm_transport=httpx.MockTransport(
                _wrap_whm_version(
                    stub.whm_handler,
                    {"metadata": {"result": 1}, "data": {"version": "11.134.0.78"}},
                )
            ),
            cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
        )
        results = engine.run_batch(
            sites=[SiteInfo(domain="client.example.com", username="cuser", disk_used="10M", disk_used_mb=10.0)],
            target_dir=tmp_path / "Backups_Website",
            scope=BackupScope(mode=BackupMode.WEBSITE),
            concurrency=1,
            site_delay_seconds=0,
        )

        assert len(results) == 1
        res = results[0]
        assert res.status == BackupStatus.COMPLETED
        assert res.whm_version == "11.134.0.78"

        manifest = json.loads((Path(res.backup_dir) / "backup_manifest.json").read_text(encoding="utf-8"))
        assert manifest["site"]["whm_cpanel_version"] == "11.134.0.78"

        restore_txt = (Path(res.backup_dir) / "RESTORE.txt").read_text(encoding="utf-8")
        assert "WHM/cPanel: 11.134.0.78" in restore_txt

        updated_srv = db.get_server(srv.id)
        assert updated_srv is not None
        assert updated_srv.whm_version == "11.134.0.78"

        history = db.list_history()
        assert len(history) == 1
        assert history[0].whm_version == "11.134.0.78"
        run_row = db.get_backup_run(history[0].run_id)
        assert run_row is not None
        assert run_row["whm_version"] == "11.134.0.78"

        # Also verify Full Account Backup propagates detected WHM version to manifest & history
        full_stub = _StubFullBackupServer(is_root=False, server_disk_denied=True, pending_polls_before_complete=1)
        full_engine = BackupEngine(
            server=srv,
            api_token="TOKEN_COMPAT_FULL",
            db=db,
            max_retries=1,
            whm_transport=httpx.MockTransport(
                _wrap_whm_version(
                    full_stub.whm_handler,
                    {"metadata": {"result": 1}, "data": {"version": "11.134.0.78"}},
                )
            ),
            cpanel_transport=httpx.MockTransport(full_stub.cpanel_handler),
            full_backup_poll_interval=0.01,
            full_backup_stability_seconds=0.01,
            full_backup_timeout=10.0,
        )
        full_results = full_engine.run_batch(
            sites=[SiteInfo(domain="full.example.com", username="resuser", disk_used="20M", disk_used_mb=20.0)],
            target_dir=tmp_path / "Backups_Full",
            scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
            concurrency=1,
            site_delay_seconds=0,
        )
        assert len(full_results) == 1
        fres = full_results[0]
        assert fres.status == BackupStatus.COMPLETED
        assert fres.whm_version == "11.134.0.78"

        full_manifest = json.loads((Path(fres.backup_dir) / "backup_manifest.json").read_text(encoding="utf-8"))
        assert full_manifest["site"]["whm_cpanel_version"] == "11.134.0.78"
        full_restore = (Path(fres.backup_dir) / "RESTORE.txt").read_text(encoding="utf-8")
        assert "WHM/cPanel: 11.134.0.78" in full_restore
    finally:
        db.close()


def test_backup_engine_records_unknown_when_version_detection_fails(tmp_path: Path) -> None:
    stub = _StubCPanelServer()
    db = DatabaseRepository(tmp_path / "unknown_ver.db")
    try:
        srv = db.save_server(ServerConfig(id=None, name="No Version WHM", host="whm.example.com", username="reseller"))
        engine = BackupEngine(
            server=srv,
            api_token="TOKEN_COMPAT_UNKNOWN",
            db=db,
            max_retries=1,
            whm_transport=httpx.MockTransport(
                _wrap_whm_version(
                    stub.whm_handler,
                    {"metadata": {"result": 0, "reason": "restricted"}},
                    status_code=500,
                )
            ),
            cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
        )
        results = engine.run_batch(
            sites=[SiteInfo(domain="client.example.com", username="cuser", disk_used="10M", disk_used_mb=10.0)],
            target_dir=tmp_path / "Backups",
            scope=BackupScope(mode=BackupMode.WEBSITE),
            concurrency=1,
            site_delay_seconds=0,
        )

        assert len(results) == 1
        res = results[0]
        assert res.status == BackupStatus.COMPLETED
        assert res.whm_version == UNKNOWN_WHM_VERSION

        manifest = json.loads((Path(res.backup_dir) / "backup_manifest.json").read_text(encoding="utf-8"))
        assert manifest["site"]["whm_cpanel_version"] == UNKNOWN_WHM_VERSION

        restore_txt = (Path(res.backup_dir) / "RESTORE.txt").read_text(encoding="utf-8")
        assert f"WHM/cPanel: {UNKNOWN_WHM_VERSION}" in restore_txt

        history = db.list_history()
        assert len(history) == 1
        assert history[0].whm_version == UNKNOWN_WHM_VERSION
        run_row = db.get_backup_run(history[0].run_id)
        assert run_row is not None
        assert run_row["whm_version"] == UNKNOWN_WHM_VERSION
    finally:
        db.close()


def test_legacy_sqlite_schema_migrates_whm_version_column_cleanly(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    raw = sqlite3.connect(db_path)
    try:
        raw.executescript(
            """
            CREATE TABLE servers (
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
            CREATE TABLE backup_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id INTEGER,
                server_name TEXT NOT NULL,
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
            CREATE TABLE site_backups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                server_id INTEGER,
                server_name TEXT NOT NULL,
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
            """
        )
        raw.execute(
            """
            INSERT INTO servers (id, name, host, whm_port, username, created_at, updated_at)
            VALUES (1, 'Legacy WHM', 'legacy.example.com', 2087, 'reseller', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')
            """
        )
        raw.execute(
            """
            INSERT INTO backup_runs (id, server_id, server_name, scope, concurrency, target_dir, total_sites, completed_sites, failed_sites, status, started_at, finished_at)
            VALUES (1, 1, 'Legacy WHM', 'website', 1, '/tmp/bkp', 1, 1, 0, 'completed', '2026-12-01T00:00:00Z', '2026-12-01T00:01:00Z')
            """
        )
        raw.execute(
            """
            INSERT INTO site_backups (id, run_id, server_id, server_name, domain, username, scope, status, backup_path, started_at, finished_at)
            VALUES (1, 1, 1, 'Legacy WHM', 'legacy-site.example.com', 'leguser', 'website', 'completed', '/tmp/bkp/legacy', '2026-12-01T00:00:00Z', '2026-12-01T00:01:00Z')
            """
        )
        raw.commit()
    finally:
        raw.close()

    db = DatabaseRepository(db_path)
    try:
        cols_runs = {r[1] for r in db._conn.execute("PRAGMA table_info(backup_runs)").fetchall()}
        cols_sites = {r[1] for r in db._conn.execute("PRAGMA table_info(site_backups)").fetchall()}
        assert "whm_version" in cols_runs
        assert "whm_version" in cols_sites

        legacy_run = db.get_backup_run(1)
        assert legacy_run is not None
        assert legacy_run["whm_version"] == UNKNOWN_WHM_VERSION

        # Run a new backup on the migrated DB and verify both old ("Unknown") and new ("11.134.0.78") records coexist cleanly
        stub = _StubCPanelServer()
        srv = db.get_server(1)
        assert srv is not None
        engine = BackupEngine(
            server=srv,
            api_token="TOKEN_MIGRATED",
            db=db,
            max_retries=1,
            whm_transport=httpx.MockTransport(
                _wrap_whm_version(
                    stub.whm_handler,
                    {"metadata": {"result": 1}, "data": {"version": "11.134.0.78"}},
                )
            ),
            cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
        )
        engine.run_batch(
            sites=[SiteInfo(domain="new-site.example.com", username="cuser", disk_used="10M", disk_used_mb=10.0)],
            target_dir=tmp_path / "Backups",
            scope=BackupScope(mode=BackupMode.WEBSITE),
            concurrency=1,
            site_delay_seconds=0,
        )

        filtered_134 = db.list_history(search="11.134")
        assert len(filtered_134) == 1
        assert filtered_134[0].domain == "new-site.example.com"
        assert filtered_134[0].whm_version == "11.134.0.78"

        filtered_unknown = db.list_history(search=UNKNOWN_WHM_VERSION)
        assert len(filtered_unknown) == 1
        assert filtered_unknown[0].domain == "legacy-site.example.com"
        assert filtered_unknown[0].whm_version == UNKNOWN_WHM_VERSION
    finally:
        db.close()


def test_history_dialog_renders_and_filters_whm_version(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    assert app is not None

    stub = _StubCPanelServer()
    db = DatabaseRepository(tmp_path / "hist_ui.db")
    try:
        srv = db.save_server(ServerConfig(id=None, name="History WHM", host="whm.example.com", username="reseller"))

        engine_known = BackupEngine(
            server=srv,
            api_token="TOKEN_HIST_KNOWN",
            db=db,
            max_retries=1,
            whm_transport=httpx.MockTransport(
                _wrap_whm_version(
                    stub.whm_handler,
                    {"metadata": {"result": 1}, "data": {"version": "11.134.0.78"}},
                )
            ),
            cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
        )
        engine_known.run_batch(
            sites=[SiteInfo(domain="alpha.example.com", username="cuser", disk_used="10M", disk_used_mb=10.0)],
            target_dir=tmp_path / "Backups_Alpha",
            scope=BackupScope(mode=BackupMode.WEBSITE),
            concurrency=1,
            site_delay_seconds=0,
        )

        engine_unknown = BackupEngine(
            server=srv,
            api_token="TOKEN_HIST_UNKNOWN",
            db=db,
            max_retries=1,
            whm_transport=httpx.MockTransport(
                _wrap_whm_version(stub.whm_handler, status_code=500)
            ),
            cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
        )
        engine_unknown.run_batch(
            sites=[SiteInfo(domain="beta.example.com", username="cuser", disk_used="10M", disk_used_mb=10.0)],
            target_dir=tmp_path / "Backups_Beta",
            scope=BackupScope(mode=BackupMode.WEBSITE),
            concurrency=1,
            site_delay_seconds=0,
        )

        dlg = HistoryDialog(db)
        try:
            assert dlg.table.columnCount() == 10
            assert dlg.table.horizontalHeaderItem(2).text() == "WHM / cPanel"
            assert dlg.table.rowCount() == 2
            versions_in_ui = {dlg.table.item(r, 2).text() for r in range(dlg.table.rowCount())}
            assert versions_in_ui == {"11.134.0.78", UNKNOWN_WHM_VERSION}

            dlg.search_edit.setText("11.134")
            assert dlg.table.rowCount() == 1
            assert dlg.table.item(0, 2).text() == "11.134.0.78"
            assert dlg.table.item(0, 3).text() == "alpha.example.com"

            dlg.search_edit.setText(UNKNOWN_WHM_VERSION)
            assert dlg.table.rowCount() == 1
            assert dlg.table.item(0, 2).text() == UNKNOWN_WHM_VERSION
            assert dlg.table.item(0, 3).text() == "beta.example.com"
        finally:
            dlg.close()
    finally:
        db.close()


def test_readmes_document_compatibility_separate_mock_and_real_and_contain_no_secrets() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    readme_en = (repo_root / "README.md").read_text(encoding="utf-8")
    readme_tr = (repo_root / "README.tr.md").read_text(encoding="utf-8")

    # Both READMEs must have the Compatibility & Tested Environments section
    assert "## Compatibility & Tested Environments" in readme_en
    assert "## Compatibility & Tested Environments" in readme_tr

    # Separate real-world vs mock test tables and explicit untested disclaimer (EN)
    assert "### Real-World Tested Environments" in readme_en
    assert "### Automated Mock Test Coverage" in readme_en
    assert "### Untested Versions & Verification Policy" in readme_en
    assert "11.134.x" in readme_en
    assert "Reseller" in readme_en
    assert "Website Backup" in readme_en
    assert "Real server test" in readme_en
    assert "not verified" in readme_en
    assert "not claimed as supported" in readme_en
    assert "Unknown" in readme_en
    assert "Root" in readme_en and "SSH" in readme_en and "Full Account Backup" in readme_en

    # Separate real-world vs mock test tables and explicit untested disclaimer (TR)
    assert "### Gerçek Ortamda Test Edilen Ortamlar" in readme_tr
    assert "### Otomatik Mock Test Kapsamı" in readme_tr
    assert "### Test Edilmemiş Sürümler ve Doğrulama Politikası" in readme_tr
    assert "11.134.x" in readme_tr
    assert "Reseller" in readme_tr
    assert "Website Backup" in readme_tr
    assert "Gerçek sunucu testi" in readme_tr
    assert "doğrulanmış" in readme_tr
    assert "Unknown" in readme_tr
    assert "Root" in readme_tr and "SSH" in readme_tr and "Full Account Backup" in readme_tr

    # Ensure zero real server hostnames, IPs, credentials, or private tokens appear in documentation
    import re

    for text in (readme_en, readme_tr):
        scrubbed_versions = re.sub(r"\b11\.\d+\.\d+\.\d+\b", "", text)
        assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", scrubbed_versions)
        assert not re.search(r"\bcpsess\d{6,}\b", text, re.IGNORECASE)
        assert "whm_token=" not in text.lower()
        assert "password=" not in text.lower()
        assert "-----begin" not in text.lower()

