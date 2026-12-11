"""End-to-end tests for BackupEngine: scope, layout, integrity, retries, cancel, cleanup."""

from __future__ import annotations

import gzip
import io
import threading
import zipfile
from datetime import datetime
from pathlib import Path

import httpx

from app.engine.backup_engine import BackupEngine, create_unique_backup_dir
from app.models import BackupScope, BackupStatus, ServerConfig, SiteInfo
from app.storage.database import DatabaseRepository


def _build_real_zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("public_html/index.php", "<?php echo 'Hello World'; ?>")
        zf.writestr("public_html/.htaccess", "RewriteEngine On\n")
        zf.writestr("public_html/assets/app.css", "body { color: #fff; }\n")
    return buf.getvalue()


def _build_real_sql_gz(db_name: str) -> bytes:
    sql = (
        f"-- MySQL dump 10.13  Distrib 8.0.36\n"
        f"-- Host: localhost    Database: {db_name}\n"
        f"DROP TABLE IF EXISTS `posts`;\n"
        f"CREATE TABLE `posts` (`id` INT PRIMARY KEY, `title` VARCHAR(100));\n"
        f"INSERT INTO `posts` VALUES (1, 'Backup OK for {db_name}');\n"
        f"-- Dump completed on 2026-12-11 13:00:00\n"
    ).encode("utf-8")
    return gzip.compress(sql)


class _StubCPanelServer:
    """In-memory HTTP stub implementing official WHM API 1 + cPanel SSO endpoints."""

    def __init__(
        self,
        fail_first_download: bool = False,
        corrupt_zip: bool = False,
        html_sql_error: bool = False,
    ) -> None:
        self.zip_bytes = _build_real_zip_bytes()
        self.fail_first_download = fail_first_download
        self.corrupt_zip = corrupt_zip
        self.html_sql_error = html_sql_error
        self.download_attempts = 0
        self.created_temp_archives: list[str] = []
        self.deleted_temp_archives: list[str] = []
        self.fullbackup_called = False

    def whm_handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        params = dict(request.url.params)
        if "fullbackup" in path or "pkgacct" in path:
            self.fullbackup_called = True
            return httpx.Response(500)

        if path.endswith("/json-api/create_user_session"):
            user = params["user"]
            return httpx.Response(
                200,
                json={
                    "data": {
                        "url": f"https://whm.example.com:2083/cpsess777888999/login/?session={user}:abc",
                        "cp_security_token": "/cpsess777888999",
                    },
                    "metadata": {"result": 1, "reason": "OK"},
                },
            )

        if path.endswith("/json-api/cpanel"):
            user = params["cpanel_jsonapi_user"]
            mod = params["cpanel_jsonapi_module"]
            func = params["cpanel_jsonapi_func"]

            if mod == "Fileman" and func == "list_files":
                return httpx.Response(
                    200,
                    json={"result": {"status": 1, "data": [{"file": "index.php"}, {"file": ".htaccess"}]}},
                )
            if mod == "Fileman" and func == "fileop" and params.get("op") == "compress":
                assert params.get("sourcefiles") == "public_html"
                dest_name = params["destfiles"]
                self.created_temp_archives.append(dest_name)
                return httpx.Response(
                    200,
                    json={
                        "cpanelresult": {
                            "event": {"result": 1},
                            "data": [{"result": 1, "dest": f"/home/{user}/{dest_name}"}],
                        }
                    },
                )
            if mod == "Fileman" and func == "get_file_information":
                path_arg = params.get("path", "")
                if path_arg in self.deleted_temp_archives:
                    return httpx.Response(200, json={"result": {"status": 0, "errors": ["Not found"]}})
                return httpx.Response(
                    200,
                    json={
                        "result": {
                            "status": 1,
                            "data": {
                                "fullpath": f"/home/{user}/{path_arg}",
                                "size": len(self.zip_bytes),
                            },
                        }
                    },
                )
            if mod == "Fileman" and func == "fileop" and params.get("op") == "unlink":
                self.deleted_temp_archives.append(params["sourcefiles"])
                return httpx.Response(
                    200,
                    json={"cpanelresult": {"event": {"result": 1}, "data": [{"result": 1}]}},
                )
            if mod == "Mysql" and func == "list_databases":
                return httpx.Response(
                    200,
                    json={
                        "result": {
                            "status": 1,
                            "data": [{"database": f"{user}_wp"}, {"database": f"{user}_db2"}],
                        }
                    },
                )

        return httpx.Response(404, json={"metadata": {"result": 0, "reason": f"Unknown endpoint {path}"}})

    def cpanel_handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if "/login/" in path:
            return httpx.Response(200, text="OK", headers={"Set-Cookie": "cpsession=testcookie; Path=/"})
        if "/download" in path:
            self.download_attempts += 1
            if self.fail_first_download and self.download_attempts == 1:
                raise httpx.ReadTimeout("Simulated transient network drop")
            if self.corrupt_zip:
                return httpx.Response(200, content=b"NOT_A_VALID_ZIP_STREAM", headers={"Content-Type": "application/zip"})
            return httpx.Response(
                200,
                content=self.zip_bytes,
                headers={"Content-Type": "application/zip", "Content-Length": str(len(self.zip_bytes))},
            )
        if "/getsqlbackup/" in path:
            if self.html_sql_error:
                return httpx.Response(200, content=b"<!DOCTYPE html><html>Login</html>", headers={"Content-Type": "text/html"})
            db_part = path.split("/getsqlbackup/", 1)[1].removesuffix(".sql.gz")
            gz_bytes = _build_real_sql_gz(db_part)
            return httpx.Response(
                200,
                content=gz_bytes,
                headers={"Content-Type": "application/gzip", "Content-Length": str(len(gz_bytes))},
            )
        return httpx.Response(404)


def test_full_concurrent_backup_verifies_layout_hidden_files_sql_and_cleanup(tmp_path: Path) -> None:
    stub = _StubCPanelServer(fail_first_download=True)
    db = DatabaseRepository(tmp_path / "app.db")
    try:
        srv = db.save_server(ServerConfig(id=None, name="Prod", host="whm.example.com", username="root"))
        sites = [
            SiteInfo(domain="example.com", username="ex1"),
            SiteInfo(domain="example2.com", username="ex2"),
        ]
        engine = BackupEngine(
            server=srv,
            api_token="TOKEN_TEST_12345",
            db=db,
            max_retries=3,
            retry_backoff=0.05,
            whm_transport=httpx.MockTransport(stub.whm_handler),
            cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
        )
        target_dir = tmp_path / "Backups"
        results = engine.run_batch(
            sites=sites,
            target_dir=target_dir,
            scope=BackupScope(include_public_html=True, include_databases=True),
            concurrency=2,
        )

        assert len(results) == 2
        assert all(r.status == BackupStatus.COMPLETED and r.verified for r in results)
        assert stub.fullbackup_called is False
        # Retry occurred on transient timeout
        assert stub.download_attempts >= 3
        # Every single temporary remote archive MUST have been cleaned up
        assert set(stub.created_temp_archives) == set(stub.deleted_temp_archives)
        assert len(stub.created_temp_archives) == 2

        for r in results:
            bdir = Path(r.backup_dir)
            pub_zip = bdir / "public_html.zip"
            assert pub_zip.is_file()
            with zipfile.ZipFile(pub_zip, "r") as zf:
                names = set(zf.namelist())
                assert "public_html/.htaccess" in names
                assert "public_html/index.php" in names

            sql_dir = bdir / "sql"
            sql_files = sorted(p.name for p in sql_dir.glob("*.sql"))
            assert sql_files == [f"{r.site.username}_db2.sql", f"{r.site.username}_wp.sql"]
            for sf in sql_dir.glob("*.sql"):
                assert "CREATE TABLE" in sf.read_text(encoding="utf-8")

        # Verify SQLite recorded both completed backups
        last_map = db.get_last_successful_backups(srv.id)
        assert set(last_map.keys()) == {"example.com", "example2.com"}
    finally:
        db.close()


def test_corrupted_zip_fails_and_still_cleans_remote_temp_archive(tmp_path: Path) -> None:
    stub = _StubCPanelServer(corrupt_zip=True)
    srv = ServerConfig(id=1, name="Prod", host="whm.example.com", username="root")
    engine = BackupEngine(
        server=srv,
        api_token="TOKEN_TEST_12345",
        max_retries=1,
        retry_backoff=0.05,
        whm_transport=httpx.MockTransport(stub.whm_handler),
        cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
    )
    results = engine.run_batch(
        sites=[SiteInfo(domain="broken.com", username="brk")],
        target_dir=tmp_path / "Backups",
        scope=BackupScope(include_public_html=True, include_databases=False),
        concurrency=1,
    )
    assert len(results) == 1
    assert results[0].status == BackupStatus.FAILED
    assert results[0].verified is False
    # Remote temporary archive MUST still be cleaned up in finally block!
    assert len(stub.created_temp_archives) == 1
    assert stub.created_temp_archives == stub.deleted_temp_archives
    # No leftover .part files locally
    assert list((tmp_path / "Backups").rglob("*.part")) == []


def test_sql_only_scope_does_not_compress_public_html(tmp_path: Path) -> None:
    stub = _StubCPanelServer()
    srv = ServerConfig(id=1, name="Prod", host="whm.example.com", username="root")
    engine = BackupEngine(
        server=srv,
        api_token="TOKEN_TEST_12345",
        whm_transport=httpx.MockTransport(stub.whm_handler),
        cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
    )
    results = engine.run_batch(
        sites=[SiteInfo(domain="sqlonly.com", username="sqlu")],
        target_dir=tmp_path / "Backups",
        scope=BackupScope(include_public_html=False, include_databases=True),
        concurrency=1,
    )
    assert results[0].status == BackupStatus.COMPLETED
    assert stub.created_temp_archives == []
    assert not (Path(results[0].backup_dir) / "public_html.zip").exists()
    assert len(list((Path(results[0].backup_dir) / "sql").glob("*.sql"))) == 2


def test_unique_backup_dir_never_overwrites_existing(tmp_path: Path) -> None:
    fixed = datetime(2026, 12, 11, 13, 0, 25)
    d1 = create_unique_backup_dir(tmp_path, "example.com", now=fixed)
    d2 = create_unique_backup_dir(tmp_path, "example.com", now=fixed)
    d3 = create_unique_backup_dir(tmp_path, "example.com", now=fixed)
    assert d1.name == "2026-12-11_13-00"
    assert d2.name == "2026-12-11_13-00-25"
    assert d3.name == "2026-12-11_13-00-25_2"
    assert len({d1, d2, d3}) == 3


def test_cancellation_marks_site_cancelled(tmp_path: Path) -> None:
    stub = _StubCPanelServer()
    srv = ServerConfig(id=1, name="Prod", host="whm.example.com", username="root")
    engine = BackupEngine(
        server=srv,
        api_token="TOKEN_TEST_12345",
        whm_transport=httpx.MockTransport(stub.whm_handler),
        cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
    )
    cancel_evt = threading.Event()
    cancel_evt.set()
    results = engine.run_batch(
        sites=[SiteInfo(domain="stopme.com", username="stopu")],
        target_dir=tmp_path / "Backups",
        scope=BackupScope(True, True),
        concurrency=2,
        site_delay_seconds=0,
        cancel_event=cancel_evt,
    )
    assert results[0].status == BackupStatus.CANCELLED
    assert results[0].verified is False


def test_inter_site_delay_paces_multiple_sites(tmp_path: Path) -> None:
    import time

    stub = _StubCPanelServer()
    srv = ServerConfig(id=1, name="Prod", host="whm.example.com", username="root")
    engine = BackupEngine(
        server=srv,
        api_token="TOKEN_TEST_12345",
        whm_transport=httpx.MockTransport(stub.whm_handler),
        cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
    )
    sites = [
        SiteInfo(domain="pace1.com", username="pace1"),
        SiteInfo(domain="pace2.com", username="pace2"),
        SiteInfo(domain="pace3.com", username="pace3"),
    ]
    t0 = time.monotonic()
    results = engine.run_batch(
        sites=sites,
        target_dir=tmp_path / "Backups",
        scope=BackupScope(include_public_html=False, include_databases=True),
        concurrency=2,
        site_delay_seconds=0.35,
    )
    elapsed = time.monotonic() - t0
    assert len(results) == 3
    assert all(r.status == BackupStatus.COMPLETED for r in results)
    # 3 sites with 0.35s gap between starts requires at least ~0.65s total
    assert elapsed >= 0.65


def test_website_backup_defaults_artifacts_and_optional_sql_gz(tmp_path: Path) -> None:
    import json

    from app.config import DEFAULT_CONCURRENCY
    from app.models import BackupMode
    from app.security.validators import verify_checksums_file, verify_gzip_sql_dump

    assert DEFAULT_CONCURRENCY == 1
    default_scope = BackupScope()
    assert default_scope.mode == BackupMode.WEBSITE
    assert default_scope.compress_sql is False

    stub = _StubCPanelServer()
    srv = ServerConfig(id=1, name="Prod", host="whm.example.com", username="root")
    secret_token = "TOKEN_SECRET_DO_NOT_LEAK_999"
    engine = BackupEngine(
        server=srv,
        api_token=secret_token,
        whm_transport=httpx.MockTransport(stub.whm_handler),
        cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
    )

    results = engine.run_batch(
        sites=[SiteInfo(domain="gzsite.com", username="gzu")],
        target_dir=tmp_path / "Backups",
        scope=BackupScope(include_public_html=True, include_databases=True, compress_sql=True),
        concurrency=1,
        site_delay_seconds=0,
    )
    assert len(results) == 1
    res = results[0]
    assert res.status == BackupStatus.COMPLETED
    assert res.verified is True

    bdir = Path(res.backup_dir)
    sql_dir = bdir / "sql"
    gz_files = sorted(sql_dir.glob("*.sql.gz"))
    assert len(gz_files) == 2
    assert list(sql_dir.glob("*.sql")) == []
    assert list(sql_dir.glob("*.part")) == []
    for gzf in gz_files:
        assert verify_gzip_sql_dump(gzf) > 0

    # Verify checksums.sha256, backup_manifest.json, and RESTORE.txt
    ok, issues = verify_checksums_file(bdir)
    assert ok is True and issues == []

    manifest_raw = (bdir / "backup_manifest.json").read_text(encoding="utf-8")
    assert secret_token not in manifest_raw
    manifest = json.loads(manifest_raw)
    assert manifest["backup"]["backup_mode"] == "website"
    assert manifest["backup"]["includes_sensitive_account_data"] is False
    assert manifest["backup"]["scope"]["compress_sql"] is True
    assert "integrity_disclaimer" in manifest
    assert len(manifest["files"]) == 3  # public_html.zip + 2 .sql.gz

    restore_text = (bdir / "RESTORE.txt").read_text(encoding="utf-8")
    assert secret_token not in restore_text
    assert "sha256sum -c checksums.sha256" in restore_text
    assert "gunzip -c" in restore_text

