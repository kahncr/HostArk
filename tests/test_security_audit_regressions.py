"""Dedicated regression tests for all 18 findings from the v1.0.0 security & quality audit."""

from __future__ import annotations

import errno
import gzip
import io
import json
import logging
import os
import shutil
import sqlite3
import ssl
import stat
import subprocess
import sys
import tarfile
import threading
import time
import zipfile
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import paramiko
import pytest
import yaml

from app.api.cpanel_session import CPanelSessionClient
from app.api.errors import (
    BackupCancelledError,
    IntegrityVerificationError,
    SSHTransportError,
    ValidationError,
    WHMAuthenticationError,
    WHMConnectionError,
    WHMError,
)
from app.api.ssh_client import SSHBackupClient, save_trusted_host_key
from app.api.whm_client import WHMClient
from app.config import FULL_BACKUP_MAX_SERVER_PARTITION_PCT, get_app_data_dir
from app.engine.artifacts import write_backup_artifacts
from app.engine.backup_engine import BackupEngine, _is_retryable_error, create_unique_backup_dir
from app.models import BackupMode, BackupScope, BackupStatus, ServerConfig, SiteBackupResult, SiteInfo
from app.security import logging_utils
from app.security.logging_utils import (
    CallbackLogHandler,
    SecretRedactingFilter,
    redact_secrets,
    register_secret_for_redaction,
)
from app.security.validators import (
    verify_gzip_sql_dump,
    verify_sql_dump,
    verify_tar_gz_archive,
    verify_zip_archive,
)
from app.storage import database as db_mod
from app.storage.database import DatabaseRepository


def _build_tar_gz_bytes(user: str) -> bytes:
    buf = io.BytesIO()
    prefix = f"backup-12.11.2026_13-00-00_{user}"
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        payload = b"<?php echo 'ok'; ?>"
        info = tarfile.TarInfo(f"{prefix}/homedir/public_html/index.php")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# H-01: Full Backup authoritative completion status detection
# ---------------------------------------------------------------------------
def test_h01_full_backup_rejects_unverified_completion_status_even_if_size_is_stable(tmp_path: Path) -> None:
    archive_name = "backup-12.11.2026_13-10-00_h01user.tar.gz"
    archive_bytes = _build_tar_gz_bytes("h01user")

    def _make_engine(backupinfo_complete: bool) -> tuple[BackupEngine, dict[str, object]]:
        state: dict[str, object] = {"triggered": False, "download_called": False, "deleted": []}

        def whm_handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            params = dict(request.url.params)
            if path.endswith("/json-api/myprivs"):
                return httpx.Response(200, json={"data": {"privileges": [{"all": 1}]}, "metadata": {"result": 1}})
            if path.endswith("/json-api/version"):
                return httpx.Response(200, json={"data": {"version": "11.134.0.78"}, "metadata": {"result": 1}})
            if path.endswith("/json-api/gethostname"):
                return httpx.Response(200, json={"data": {"hostname": "whm.example.com"}, "metadata": {"result": 1}})
            if path.endswith("/json-api/getdiskusage"):
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "partition": [
                                {"mount": "/home", "available": 10 * 1024 * 1024, "used": 1024, "total": 10 * 1024 * 1024, "percentage": 20.0}
                            ]
                        },
                        "metadata": {"result": 1},
                    },
                )
            if path.endswith("/json-api/create_user_session"):
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "url": "https://whm.example.com:2083/cpsess11223344/login/?session=h01user:sec",
                            "cp_security_token": "/cpsess11223344",
                        },
                        "metadata": {"result": 1},
                    },
                )
            if path.endswith("/json-api/cpanel"):
                mod = params["cpanel_jsonapi_module"]
                func = params["cpanel_jsonapi_func"]
                if mod == "Features" and func == "has_feature":
                    return httpx.Response(200, json={"result": {"status": 1, "data": 1}})
                if mod == "Quota":
                    return httpx.Response(200, json={"result": {"status": 1, "data": {"bytes_used": 1024, "byte_limit": 0}}})
                if mod == "Fileman" and func == "list_files":
                    return httpx.Response(200, json={"result": {"status": 1, "data": []}})
                if mod == "Backup" and func == "fullbackup_to_homedir":
                    state["triggered"] = True
                    return httpx.Response(200, json={"result": {"status": 1, "data": {"pid": 9001}}})
                if mod == "Backup" and func == "list_backups":
                    rows = [{"file": archive_name}] if state["triggered"] else []  # Missing status field!
                    return httpx.Response(200, json={"result": {"status": 1, "data": rows}})
                if mod == "BackupInfo" and func == "progress" and backupinfo_complete and state["triggered"]:
                    return httpx.Response(
                        200,
                        json={"result": {"status": 1, "data": [{"file": archive_name, "status": "complete"}]}},
                    )
                if mod == "Fileman" and func == "get_file_information":
                    fname = params.get("path", "")
                    if fname == archive_name and state["triggered"]:
                        return httpx.Response(
                            200,
                            json={"result": {"status": 1, "data": {"fullpath": f"/home/h01user/{archive_name}", "size": len(archive_bytes)}}},
                        )
                    return httpx.Response(200, json={"result": {"status": 0, "errors": ["Not found"]}})
                if mod == "Fileman" and func == "fileop" and params.get("op") == "unlink":
                    deleted = state["deleted"]
                    assert isinstance(deleted, list)
                    deleted.append(params["sourcefiles"])
                    return httpx.Response(200, json={"cpanelresult": {"event": {"result": 1}, "data": [{"result": 1}]}})
            return httpx.Response(404, json={"metadata": {"result": 0, "reason": "Not found"}})

        def cpanel_handler(request: httpx.Request) -> httpx.Response:
            if "/login/" in request.url.path:
                return httpx.Response(200, text="OK")
            if "/download" in request.url.path:
                state["download_called"] = True
                return httpx.Response(
                    200,
                    content=archive_bytes,
                    headers={"Content-Type": "application/gzip", "Content-Length": str(len(archive_bytes))},
                )
            return httpx.Response(404)

        srv = ServerConfig(id=1, name="WHM", host="whm.example.com", username="root")
        eng = BackupEngine(
            server=srv,
            api_token="TOKEN_H01_12345",
            whm_transport=httpx.MockTransport(whm_handler),
            cpanel_transport=httpx.MockTransport(cpanel_handler),
            full_backup_poll_interval=0.01,
            full_backup_stability_seconds=0.01,
            full_backup_timeout=5.0,
        )
        return eng, state

    # A) Without authoritative status in list_backups / BackupInfo / API2 -> MUST refuse download even though size is stable
    eng_fail, state_fail = _make_engine(backupinfo_complete=False)
    res_fail = eng_fail.run_batch(
        sites=[SiteInfo(domain="h01-fail.example.com", username="h01user")],
        target_dir=tmp_path / "FailOut",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
    )
    assert res_fail[0].status == BackupStatus.FAILED
    assert "doğrulanamadı" in res_fail[0].error_message.lower()
    assert state_fail["download_called"] is False
    assert state_fail["deleted"] == []

    # B) When BackupInfo::progress supplies authoritative "complete" status -> succeeds cleanly
    eng_ok, state_ok = _make_engine(backupinfo_complete=True)
    res_ok = eng_ok.run_batch(
        sites=[SiteInfo(domain="h01-ok.example.com", username="h01user")],
        target_dir=tmp_path / "OkOut",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
    )
    assert res_ok[0].status == BackupStatus.COMPLETED
    assert res_ok[0].verified is True
    assert state_ok["download_called"] is True
    assert state_ok["deleted"] == [archive_name]


# ---------------------------------------------------------------------------
# H-02: Strict archive ownership verification & Trash fallback safety
# ---------------------------------------------------------------------------
def test_h02_full_backup_never_deletes_ambiguous_or_unowned_archives_and_protects_trash(tmp_path: Path) -> None:
    arch_a = "backup-12.11.2026_13-05-00_h02user.tar.gz"
    arch_b = "backup-12.11.2026_13-05-05_h02user.tar.gz"
    arch_bytes = _build_tar_gz_bytes("h02user")

    # 1) Ambiguous: two new archives appear concurrently during polling -> abort & delete nothing
    state1: dict[str, object] = {"triggered": False, "deleted": []}

    def whm_ambiguous(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        params = dict(request.url.params)
        if path.endswith("/json-api/myprivs"):
            return httpx.Response(200, json={"data": {"privileges": [{"all": 1}]}, "metadata": {"result": 1}})
        if path.endswith("/json-api/getdiskusage"):
            return httpx.Response(200, json={"data": {"partition": [{"mount": "/home", "available": 10**7, "used": 1, "total": 10**7, "percentage": 10.0}]}, "metadata": {"result": 1}})
        if path.endswith("/json-api/cpanel"):
            mod, func = params["cpanel_jsonapi_module"], params["cpanel_jsonapi_func"]
            if mod == "Features":
                return httpx.Response(200, json={"result": {"status": 1, "data": 1}})
            if mod == "Quota":
                return httpx.Response(200, json={"result": {"status": 1, "data": {"bytes_used": 1024, "byte_limit": 0}}})
            if mod == "Fileman" and func == "list_files":
                return httpx.Response(200, json={"result": {"status": 1, "data": []}})
            if mod == "Backup" and func == "fullbackup_to_homedir":
                state1["triggered"] = True
                return httpx.Response(200, json={"result": {"status": 1, "data": {"pid": 11}}})
            if mod == "Backup" and func == "list_backups":
                rows = [{"file": arch_a, "status": "complete"}, {"file": arch_b, "status": "complete"}] if state1["triggered"] else []
                return httpx.Response(200, json={"result": {"status": 1, "data": rows}})
            if mod == "Fileman" and func == "fileop" and params.get("op") == "unlink":
                assert isinstance(state1["deleted"], list)
                state1["deleted"].append(params["sourcefiles"])
                return httpx.Response(200, json={"cpanelresult": {"event": {"result": 1}, "data": [{"result": 1}]}})
        return httpx.Response(404, json={"metadata": {"result": 0, "reason": "Not found"}})

    srv = ServerConfig(id=1, name="WHM", host="whm.example.com", username="root")
    eng1 = BackupEngine(
        server=srv,
        api_token="TOKEN_H02_1",
        whm_transport=httpx.MockTransport(whm_ambiguous),
        cpanel_transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
        full_backup_poll_interval=0.01,
        full_backup_stability_seconds=0.0,
    )
    res1 = eng1.run_batch(
        sites=[SiteInfo(domain="h02.example.com", username="h02user")],
        target_dir=tmp_path / "Out1",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
    )
    assert res1[0].status == BackupStatus.FAILED
    assert state1["deleted"] == []

    # 2) Post-download verification catches a 2nd backup that appeared mid-download -> refuses to delete!
    state2: dict[str, object] = {"triggered": False, "downloaded": False, "deleted": []}

    def whm_late_second(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        params = dict(request.url.params)
        if path.endswith("/json-api/myprivs"):
            return httpx.Response(200, json={"data": {"privileges": [{"all": 1}]}, "metadata": {"result": 1}})
        if path.endswith("/json-api/getdiskusage"):
            return httpx.Response(200, json={"data": {"partition": [{"mount": "/home", "available": 10**7, "used": 1, "total": 10**7, "percentage": 10.0}]}, "metadata": {"result": 1}})
        if path.endswith("/json-api/create_user_session"):
            return httpx.Response(
                200,
                json={"data": {"url": "https://whm.example.com:2083/cpsess1/login/?session=h02user:x", "cp_security_token": "/cpsess1"}, "metadata": {"result": 1}},
            )
        if path.endswith("/json-api/cpanel"):
            mod, func = params["cpanel_jsonapi_module"], params["cpanel_jsonapi_func"]
            if mod == "Features":
                return httpx.Response(200, json={"result": {"status": 1, "data": 1}})
            if mod == "Quota":
                return httpx.Response(200, json={"result": {"status": 1, "data": {"bytes_used": 1024, "byte_limit": 0}}})
            if mod == "Fileman" and func == "list_files":
                data = [{"file": arch_a}, {"file": arch_b}] if state2["downloaded"] else ([{"file": arch_a}] if state2["triggered"] else [])
                return httpx.Response(200, json={"result": {"status": 1, "data": data}})
            if mod == "Backup" and func == "fullbackup_to_homedir":
                state2["triggered"] = True
                return httpx.Response(200, json={"result": {"status": 1, "data": {"pid": 22}}})
            if mod == "Backup" and func == "list_backups":
                if not state2["triggered"]:
                    return httpx.Response(200, json={"result": {"status": 1, "data": []}})
                rows = [{"file": arch_a, "status": "complete"}]
                if state2["downloaded"]:
                    rows.append({"file": arch_b, "status": "complete"})
                return httpx.Response(200, json={"result": {"status": 1, "data": rows}})
            if mod == "Fileman" and func == "get_file_information":
                if params.get("path") == arch_a:
                    return httpx.Response(200, json={"result": {"status": 1, "data": {"fullpath": f"/home/h02user/{arch_a}", "size": len(arch_bytes)}}})
                return httpx.Response(200, json={"result": {"status": 0, "errors": ["Missing"]}})
            if mod == "Fileman" and func == "fileop" and params.get("op") == "unlink":
                assert isinstance(state2["deleted"], list)
                state2["deleted"].append(params["sourcefiles"])
                return httpx.Response(200, json={"cpanelresult": {"event": {"result": 1}, "data": [{"result": 1}]}})
        return httpx.Response(404, json={"metadata": {"result": 0, "reason": "Not found"}})

    def cpanel_ok(request: httpx.Request) -> httpx.Response:
        if "/login/" in request.url.path:
            return httpx.Response(200, text="OK")
        state2["downloaded"] = True
        return httpx.Response(200, content=arch_bytes, headers={"Content-Type": "application/gzip", "Content-Length": str(len(arch_bytes))})

    eng2 = BackupEngine(
        server=srv,
        api_token="TOKEN_H02_2",
        whm_transport=httpx.MockTransport(whm_late_second),
        cpanel_transport=httpx.MockTransport(cpanel_ok),
        full_backup_poll_interval=0.01,
        full_backup_stability_seconds=0.0,
    )
    res2 = eng2.run_batch(
        sites=[SiteInfo(domain="h02-late.example.com", username="h02user")],
        target_dir=tmp_path / "Out2",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
    )
    assert res2[0].status == BackupStatus.COMPLETED
    assert res2[0].remote_archive_cleaned is False
    assert state2["deleted"] == []
    assert any("otomatik silinmedi" in w for w in res2[0].warnings)

    # 3) Pre-existing .trash/<archive> blocks Trash::remove fallback
    trash_calls: list[str] = []

    def whm_trash_guard(request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        mod, func = params.get("cpanel_jsonapi_module"), params.get("cpanel_jsonapi_func")
        if mod == "Fileman" and func == "fileop" and params.get("op") == "unlink":
            return httpx.Response(200, json={"cpanelresult": {"event": {"result": 1}, "data": [{"result": 0}]}})
        if mod == "Fileman" and func == "get_file_information":
            # Both home file AND .trash/<archive> exist
            return httpx.Response(200, json={"result": {"status": 1, "data": {"fullpath": f"/home/h02user/{params.get('path')}", "size": 123}}})
        if mod in ("Fileman", "Trash") and func in ("trash_file", "remove"):
            trash_calls.append(f"{mod}::{func}")
            return httpx.Response(200, json={"result": {"status": 1, "data": []}})
        return httpx.Response(404)

    with WHMClient(srv, "TOKEN_TRASH_1", transport=httpx.MockTransport(whm_trash_guard)) as client:
        assert client.delete_full_backup_archive("h02user", arch_a) is False
        assert trash_calls == []


# ---------------------------------------------------------------------------
# H-03: cPanel SSO session= query secret & exception traceback redaction
# ---------------------------------------------------------------------------
def test_h03_sso_login_url_session_parameter_and_exception_tracebacks_are_redacted() -> None:
    session_secret = "OneTimeSsoSecretValue_998877"
    sso_url = f"https://whm.example.com:2083/cpsess55443322/login/?session=cpaneluser%3A{session_secret}&other=ok"

    def whm_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"data": {"url": sso_url, "cp_security_token": "/cpsess55443322"}, "metadata": {"result": 1}},
        )

    srv = ServerConfig(id=1, name="WHM", host="whm.example.com", username="root")
    with WHMClient(srv, "WHM_TOK_H03", transport=httpx.MockTransport(whm_handler)) as whm:
        returned_url, _ = whm.create_user_session("cpaneluser")
        assert returned_url == sso_url

    scrubbed = redact_secrets(f"Timeout requesting {sso_url} and raw {session_secret}")
    assert session_secret not in scrubbed
    assert "cpsess55443322" not in scrubbed
    assert "other=ok" in scrubbed

    captured: list[str] = []
    callback_handler = CallbackLogHandler(lambda _ts, _lvl, msg: captured.append(msg))
    redacting_filter = SecretRedactingFilter()

    try:
        raise RuntimeError(f"Connect failed on {sso_url}")
    except RuntimeError:
        exc_info = sys.exc_info()
        rec1 = logging.LogRecord("whm_backup.test", logging.ERROR, __file__, 1, "Err %s", (sso_url,), exc_info)
        redacting_filter.filter(rec1)
        assert session_secret not in rec1.getMessage()
        assert rec1.exc_text is not None
        assert session_secret not in rec1.exc_text

        rec2 = logging.LogRecord("whm_backup.test", logging.ERROR, __file__, 1, "Direct emit %s", (sso_url,), exc_info)
        callback_handler.emit(rec2)
        assert captured and session_secret not in captured[0]
        assert rec2.exc_text is not None and session_secret not in rec2.exc_text


# ---------------------------------------------------------------------------
# H-04: cPanel SSO origin verification & strict redirect blocking
# ---------------------------------------------------------------------------
def test_h04_cpanel_session_enforces_allowed_origin_and_blocks_cross_origin_or_http_redirects(tmp_path: Path) -> None:
    # 1) Wrong host / wrong port / embedded creds rejected at construction
    with pytest.raises(WHMError):
        CPanelSessionClient(
            "https://evil.example.com:2083/cpsess123/login/?session=u:s",
            "/cpsess123",
            allowed_hosts={"whm.example.com"},
            expected_port=2083,
        )
    with pytest.raises(WHMError):
        CPanelSessionClient(
            "https://whm.example.com:9443/cpsess123/login/?session=u:s",
            "/cpsess123",
            allowed_hosts={"whm.example.com"},
            expected_port=2083,
        )
    with pytest.raises(WHMError):
        CPanelSessionClient(
            "https://user:pass@whm.example.com:2083/cpsess123/login/?session=u:s",
            "/cpsess123",
            allowed_hosts={"whm.example.com"},
            expected_port=2083,
        )

    # 2) Same-origin HTTPS redirect in redeem() succeeds, cross-origin or http:// redirect is blocked
    evil_reached = False

    def cross_origin_handler(request: httpx.Request) -> httpx.Response:
        nonlocal evil_reached
        if request.url.host != "whm.example.com":
            evil_reached = True
        return httpx.Response(302, headers={"Location": "https://attacker.example.com:2083/steal"})

    sess_cross = CPanelSessionClient(
        "https://whm.example.com:2083/cpsess123/login/?session=u:tok",
        "/cpsess123",
        allowed_hosts={"whm.example.com"},
        expected_port=2083,
        transport=httpx.MockTransport(cross_origin_handler),
    )
    with pytest.raises(WHMError):
        sess_cross.redeem()
    assert evil_reached is False

    sess_downgrade = CPanelSessionClient(
        "https://whm.example.com:2083/cpsess123/login/?session=u:tok",
        "/cpsess123",
        allowed_hosts={"whm.example.com"},
        expected_port=2083,
        transport=httpx.MockTransport(lambda _r: httpx.Response(302, headers={"Location": "http://whm.example.com:2083/login"})),
    )
    with pytest.raises(WHMError):
        sess_downgrade.redeem()

    # 3) Same-origin HTTPS redirect in redeem() updates cpsess token, and 3xx during download is rejected
    def same_origin_then_redirect_dl(request: httpx.Request) -> httpx.Response:
        if "/login/" in request.url.path:
            return httpx.Response(302, headers={"Location": "/cpsess999888777/frontend/jupiter/index.html"})
        if "/frontend/" in request.url.path:
            return httpx.Response(200, text="OK")
        if "/download" in request.url.path:
            return httpx.Response(302, headers={"Location": "https://whm.example.com:2083/other"})
        return httpx.Response(404)

    sess_ok = CPanelSessionClient(
        "https://whm.example.com:2083/cpsess123/login/?session=u:tok",
        "/cpsess123",
        allowed_hosts={"whm.example.com"},
        expected_port=2083,
        transport=httpx.MockTransport(same_origin_then_redirect_dl),
    )
    sess_ok.redeem()
    assert sess_ok.cp_security_token == "cpsess999888777"
    with pytest.raises(WHMAuthenticationError):
        sess_ok.download_remote_file("/home/u/test.zip", tmp_path / "out.part")


# ---------------------------------------------------------------------------
# M-01: Concurrent SSH stderr draining prevents deadlock & compress honors cancel
# ---------------------------------------------------------------------------
def test_m01_ssh_mysqldump_drains_large_stderr_without_deadlock_and_compression_honors_cancel(tmp_path: Path) -> None:
    sql_payload = gzip.compress(b"-- MySQL dump 10.13\nSELECT 1;\n-- Dump completed\n")

    class _CoupledPipeStream:
        """Simulates OS pipe backpressure: stdout stalls until stderr is concurrently drained."""

        def __init__(self, chunks: list[bytes], gate: threading.Event | None = None, on_eof: threading.Event | None = None) -> None:
            self._chunks = list(chunks)
            self._idx = 0
            self._gate = gate
            self._on_eof = on_eof
            self.channel = MagicMock()

        def read(self, _size: int = 65536) -> bytes:
            if self._idx == 0 and self._gate is not None:
                if not self._gate.wait(timeout=3.0):
                    raise TimeoutError("Deadlock: stderr was not drained concurrently before reading stdout")
            if self._idx < len(self._chunks):
                val = self._chunks[self._idx]
                self._idx += 1
                return val
            if self._on_eof is not None:
                self._on_eof.set()
            return b""

    stderr_drained = threading.Event()
    stderr_chunks = [b"Warning: table lock skipped\n"] * 400  # >10 KB across many reads
    fake_stderr = _CoupledPipeStream(stderr_chunks, on_eof=stderr_drained)
    fake_stdout = _CoupledPipeStream([sql_payload[:20], sql_payload[20:]], gate=stderr_drained)
    fake_stdout.channel.recv_exit_status.return_value = 0

    srv = ServerConfig(id=1, name="SSH", host="whm.example.com", username="root", ssh_enabled=True)
    ssh = SSHBackupClient(srv)
    fake_client = MagicMock(spec=paramiko.SSHClient)
    fake_client.exec_command.return_value = (MagicMock(), fake_stdout, fake_stderr)
    ssh._client = fake_client

    part_sql = tmp_path / "db.sql.part"
    written = ssh.dump_database_sql("user_db", part_sql)
    assert written > 0
    assert stderr_drained.is_set()
    assert b"-- Dump completed" in part_sql.read_bytes()

    # Cancel during _exec_command compression returns quickly without waiting for timeout
    cancel_evt = threading.Event()
    slow_stdout = _CoupledPipeStream([])
    slow_stderr = _CoupledPipeStream([])
    slow_stdout.channel.exit_status_ready.return_value = False
    slow_stdout.channel.recv_exit_status.return_value = 0
    fake_client.exec_command.return_value = (MagicMock(), slow_stdout, slow_stderr)
    threading.Timer(0.1, cancel_evt.set).start()
    t0 = time.monotonic()
    with pytest.raises(BackupCancelledError):
        ssh._exec_command("nice -n 19 zip -rq -y out.zip public_html", timeout=60.0, cancel_event=cancel_evt)
    assert (time.monotonic() - t0) < 2.0
    slow_stdout.channel.close.assert_called_once()


# ---------------------------------------------------------------------------
# M-02: SQL verifiers reject truncated dumps missing '-- Dump completed'
# ---------------------------------------------------------------------------
def test_m02_sql_verifiers_reject_truncated_dumps_missing_completion_footer(tmp_path: Path) -> None:
    truncated_body = (
        "-- MySQL dump 10.13  Distrib 8.0.36\n"
        "-- Host: localhost    Database: app\n"
        "CREATE TABLE `items` (`id` INT PRIMARY KEY, `data` TEXT);\n"
        + ("INSERT INTO `items` VALUES (1, 'row_payload_0123456789');\n" * 600)
        + "INSERT INTO `items` VALUES (999, 'cut_off_mid_row"
    )
    trunc_sql = tmp_path / "truncated.sql"
    trunc_sql.write_text(truncated_body, encoding="utf-8")
    with pytest.raises(IntegrityVerificationError):
        verify_sql_dump(trunc_sql)

    trunc_gz = tmp_path / "truncated.sql.gz"
    trunc_gz.write_bytes(gzip.compress(truncated_body.encode("utf-8")))
    with pytest.raises(IntegrityVerificationError):
        verify_gzip_sql_dump(trunc_gz)

    # Commentless dump cut mid-statement rejected, clean semicolon accepted
    no_comment_bad = tmp_path / "nocomment_bad.sql"
    no_comment_bad.write_text("CREATE TABLE t (id INT);\nINSERT INTO t VALUES (1", encoding="utf-8")
    with pytest.raises(IntegrityVerificationError):
        verify_sql_dump(no_comment_bad)

    no_comment_ok = tmp_path / "nocomment_ok.sql"
    no_comment_ok.write_text("CREATE TABLE t (id INT);\nINSERT INTO t VALUES (1);\n", encoding="utf-8")
    assert verify_sql_dump(no_comment_ok) > 0


# ---------------------------------------------------------------------------
# M-03: Race-free concurrent create_unique_backup_dir + symlink guard
# ---------------------------------------------------------------------------
def test_m03_create_unique_backup_dir_is_race_free_under_concurrent_threads(tmp_path: Path) -> None:
    fixed = datetime(2026, 12, 11, 14, 0, 5)
    num_threads = 16
    barrier = threading.Barrier(num_threads)
    results: list[Path] = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def worker() -> None:
        try:
            barrier.wait(timeout=5.0)
            p = create_unique_backup_dir(tmp_path, "race.example.com", now=fixed)
            with lock:
                results.append(p)
        except Exception as exc:
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(num_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)

    assert errors == []
    assert len(results) == num_threads
    assert len(set(results)) == num_threads
    assert all(p.is_dir() for p in results)

    # Symlink domain folder rejected
    outside = tmp_path / "outside"
    outside.mkdir()
    link_domain = tmp_path / "symlink.example.com"
    link_domain.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValidationError):
        create_unique_backup_dir(tmp_path, "symlink.example.com", now=fixed)


# ---------------------------------------------------------------------------
# M-04: Full Backup cancel orphan warning & 92% server partition threshold
# ---------------------------------------------------------------------------
def test_m04_full_backup_cancel_warns_about_remote_process_and_enforces_92pct_limit(tmp_path: Path) -> None:
    assert FULL_BACKUP_MAX_SERVER_PARTITION_PCT == 92.0
    cancel_evt = threading.Event()
    triggered_calls: list[str] = []
    deleted_calls: list[str] = []

    def whm_handler_factory(pct_used: float):
        state = {"triggered": False}

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            params = dict(request.url.params)
            if path.endswith("/json-api/myprivs"):
                return httpx.Response(200, json={"data": {"privileges": [{"all": 1}]}, "metadata": {"result": 1}})
            if path.endswith("/json-api/getdiskusage"):
                return httpx.Response(
                    200,
                    json={"data": {"partition": [{"mount": "/home", "available": 10**8, "used": 10**8, "total": 2 * 10**8, "percentage": pct_used}]}, "metadata": {"result": 1}},
                )
            if path.endswith("/json-api/cpanel"):
                mod, func = params["cpanel_jsonapi_module"], params["cpanel_jsonapi_func"]
                if mod == "Features":
                    return httpx.Response(200, json={"result": {"status": 1, "data": 1}})
                if mod == "Quota":
                    return httpx.Response(200, json={"result": {"status": 1, "data": {"bytes_used": 1024, "byte_limit": 0}}})
                if mod == "Fileman" and func == "list_files":
                    return httpx.Response(200, json={"result": {"status": 1, "data": []}})
                if mod == "Backup" and func == "fullbackup_to_homedir":
                    state["triggered"] = True
                    triggered_calls.append(params["cpanel_jsonapi_user"])
                    return httpx.Response(200, json={"result": {"status": 1, "data": {"pid": 333}}})
                if mod == "Backup" and func == "list_backups":
                    if not state["triggered"]:
                        return httpx.Response(200, json={"result": {"status": 1, "data": []}})
                    cancel_evt.set()
                    return httpx.Response(
                        200,
                        json={"result": {"status": 1, "data": [{"file": "backup-12.11.2026_13-10-00_m04u.tar.gz", "status": "inprogress"}]}},
                    )
                if mod == "Fileman" and func == "fileop" and params.get("op") == "unlink":
                    deleted_calls.append(params["sourcefiles"])
                    return httpx.Response(200, json={"cpanelresult": {"event": {"result": 1}, "data": [{"result": 1}]}})
            return httpx.Response(404)

        return handler

    srv = ServerConfig(id=1, name="WHM", host="whm.example.com", username="root")
    # 1) 93% full server partition rejected before triggering backup
    eng_93 = BackupEngine(
        server=srv,
        api_token="TOKEN_M04_1",
        whm_transport=httpx.MockTransport(whm_handler_factory(93.0)),
        cpanel_transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
    )
    res_93 = eng_93.run_batch(
        sites=[SiteInfo(domain="full93.example.com", username="m04u")],
        target_dir=tmp_path / "Out93",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
    )
    assert res_93[0].status == BackupStatus.FAILED
    assert "sunucu disk" in res_93[0].error_message.lower()
    assert triggered_calls == []

    # 2) Cancelling during polling warns clearly about orphan remote archive and deletes nothing
    eng_cancel = BackupEngine(
        server=srv,
        api_token="TOKEN_M04_2",
        whm_transport=httpx.MockTransport(whm_handler_factory(40.0)),
        cpanel_transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
        full_backup_poll_interval=0.01,
    )
    res_cancel = eng_cancel.run_batch(
        sites=[SiteInfo(domain="cancel.example.com", username="m04u")],
        target_dir=tmp_path / "OutCancel",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
        cancel_event=cancel_evt,
    )
    assert res_cancel[0].status == BackupStatus.CANCELLED
    assert any("sunucu ev dizininde bırakıldı" in w for w in res_cancel[0].warnings)
    assert deleted_calls == []


# ---------------------------------------------------------------------------
# M-05: Strict owner-only permissions (0700 dir / 0600 files)
# ---------------------------------------------------------------------------
@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission check")
def test_m05_sensitive_local_files_and_app_data_dir_use_strict_owner_only_permissions(tmp_path: Path, monkeypatch) -> None:
    xdg_home = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg_home))
    app_dir = get_app_data_dir()
    assert stat.S_IMODE(app_dir.stat().st_mode) == 0o700

    db_path = app_dir / "history.db"
    db = DatabaseRepository(db_path)
    try:
        db.set_setting("k", "v")
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
    finally:
        db.close()

    kh_path = app_dir / "known_hosts"
    key = paramiko.RSAKey.generate(2048)
    save_trusted_host_key("whm.example.com", 22, key, known_hosts_path=kh_path)
    assert stat.S_IMODE(kh_path.stat().st_mode) == 0o600

    import faulthandler

    import main as main_mod

    old_sys = sys.excepthook
    old_thr = threading.excepthook
    fh = main_mod._install_crash_diagnostics()
    try:
        crash_path = app_dir / "crash.log"
        assert crash_path.exists()
        assert stat.S_IMODE(crash_path.stat().st_mode) == 0o600
    finally:
        faulthandler.disable()
        if fh is not None and hasattr(fh, "close"):
            fh.close()
        sys.excepthook = old_sys
        threading.excepthook = old_thr


# ---------------------------------------------------------------------------
# M-06: GitHub Actions least privilege, SHA pinning, safe env, & checks
# ---------------------------------------------------------------------------
def test_m06_github_actions_workflows_enforce_least_privilege_sha_pinning_and_safe_env() -> None:
    root = Path(__file__).resolve().parent.parent
    for wf_rel in (".github/workflows/ci.yml", ".github/workflows/release.yml"):
        raw = (root / wf_rel).read_text(encoding="utf-8")
        data = yaml.safe_load(raw)
        for job in data["jobs"].values():
            for step in job["steps"]:
                uses = step.get("uses")
                if uses:
                    assert "@" in uses
                    ref = uses.split("@", 1)[1].split()[0]
                    assert len(ref) == 40 and all(ch in "0123456789abcdef" for ch in ref), f"Unpinned action: {uses}"

    rel_raw = (root / ".github/workflows/release.yml").read_text(encoding="utf-8")
    rel_data = yaml.safe_load(rel_raw)
    assert rel_data["permissions"] == {"contents": "read"}
    for job_name, job in rel_data["jobs"].items():
        if job_name == "publish-release":
            assert job["permissions"] == {"contents": "write"}
        else:
            assert job.get("permissions") is None
        for step in job["steps"]:
            if "run" in step:
                assert "${{ github.ref_name }}" not in step["run"], f"Unsafe shell interpolation in {job_name}"

    ci_raw = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "pip-audit -r requirements-dev.txt" in ci_raw
    assert "pip-audit -r requirements-dev.txt" in rel_raw
    assert rel_raw.count("cacert.pem") >= 2


# ---------------------------------------------------------------------------
# M-07: Single-pass tar.gz, TAR-slip, Windows drive-letter zip-slip
# ---------------------------------------------------------------------------
def test_m07_single_pass_tar_gz_rejects_tar_slip_and_zip_verifier_rejects_windows_drive_paths(
    tmp_path: Path, monkeypatch
) -> None:
    # 1) Single-pass tar.gz check (gzip.open called once, valid cPanel symlinks accepted)
    good_tar = tmp_path / "good.tar.gz"
    with tarfile.open(good_tar, "w:gz") as tf:
        data = b"<?php echo 1; ?>"
        info = tarfile.TarInfo("backup/homedir/public_html/index.php")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
        sym = tarfile.TarInfo("backup/homedir/www")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "public_html"
        tf.addfile(sym)

    real_gzip_open = gzip.open
    open_count = 0

    def counting_gzip_open(*args, **kwargs):
        nonlocal open_count
        open_count += 1
        return real_gzip_open(*args, **kwargs)

    monkeypatch.setattr(gzip, "open", counting_gzip_open)
    members, _ = verify_tar_gz_archive(good_tar, expected_min_bytes=10)
    assert members == 2
    assert open_count == 1
    monkeypatch.undo()

    # 2) TAR-slip rejected
    slip_tar = tmp_path / "slip.tar.gz"
    with tarfile.open(slip_tar, "w:gz") as tf:
        payload = b"evil"
        info = tarfile.TarInfo("../../etc/cron.d/pwn")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    with pytest.raises(IntegrityVerificationError):
        verify_tar_gz_archive(slip_tar, expected_min_bytes=10)

    # 3) Windows drive-letter inside tar and zip rejected
    win_zip = tmp_path / "win_drive.zip"
    with zipfile.ZipFile(win_zip, "w") as zf:
        zf.writestr("C:\\Windows\\System32\\evil.dll", "bad")
    with pytest.raises(IntegrityVerificationError):
        verify_zip_archive(win_zip)


# ---------------------------------------------------------------------------
# M-08: Permanent local OS errors do not trigger retries
# ---------------------------------------------------------------------------
def test_m08_non_retryable_local_os_errors_fail_immediately_without_retries(tmp_path: Path) -> None:
    assert _is_retryable_error(PermissionError("denied")) is False
    assert _is_retryable_error(FileExistsError("exists")) is False
    assert _is_retryable_error(ssl.SSLError("tls failure")) is False
    assert _is_retryable_error(OSError(errno.ENOSPC, "No space left on device")) is False
    assert _is_retryable_error(OSError(errno.EROFS, "Read-only file system")) is False
    assert _is_retryable_error(WHMConnectionError("timeout")) is True
    assert _is_retryable_error(SSHTransportError("dropped")) is True

    eng = BackupEngine(
        server=ServerConfig(id=1, name="WHM", host="whm.example.com", username="root"),
        api_token="TOKEN_M08",
        max_retries=3,
        retry_backoff=0.01,
    )
    attempts = 0

    def fail_enospc() -> None:
        nonlocal attempts
        attempts += 1
        raise OSError(errno.ENOSPC, "Disk full")

    with pytest.raises(OSError):
        eng._with_retry(fail_enospc, cancel_event=threading.Event(), label="disk-full")
    assert attempts == 1


# ---------------------------------------------------------------------------
# L-01: Worker threads never mutate SiteInfo in-place
# ---------------------------------------------------------------------------
def test_l01_worker_threads_do_not_mutate_shared_site_info_in_place(tmp_path: Path) -> None:
    def whm_handler(request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        mod, func = params.get("cpanel_jsonapi_module"), params.get("cpanel_jsonapi_func")
        if mod == "Mysql" and func == "list_databases":
            return httpx.Response(200, json={"result": {"status": 1, "data": [{"database": "u1_wp"}]}})
        return httpx.Response(404)

    def cpanel_handler(request: httpx.Request) -> httpx.Response:
        if "/login/" in request.url.path:
            return httpx.Response(200, text="OK")
        if "/getsqlbackup/" in request.url.path:
            sql = gzip.compress(b"-- MySQL dump 10.13\nSELECT 1;\n-- Dump completed\n")
            return httpx.Response(200, content=sql, headers={"Content-Type": "application/gzip", "Content-Length": str(len(sql))})
        return httpx.Response(404)

    with WHMClient(
        ServerConfig(id=1, name="WHM", host="whm.example.com", username="root"),
        "TOKEN_L01",
        transport=httpx.MockTransport(whm_handler),
    ) as _client:
        pass

    # Reuse create_user_session-aware handler
    def full_whm_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/json-api/create_user_session"):
            return httpx.Response(200, json={"data": {"url": "https://whm.example.com:2083/cpsess1/login/?session=u1:a", "cp_security_token": "/cpsess1"}, "metadata": {"result": 1}})
        return whm_handler(request)

    site = SiteInfo(domain="l01.example.com", username="u1", databases=[], database_count=0)
    eng = BackupEngine(
        server=ServerConfig(id=1, name="WHM", host="whm.example.com", username="root"),
        api_token="TOKEN_L01",
        whm_transport=httpx.MockTransport(full_whm_handler),
        cpanel_transport=httpx.MockTransport(cpanel_handler),
    )
    results = eng.run_batch(
        sites=[site],
        target_dir=tmp_path / "Backups",
        scope=BackupScope(include_public_html=False, include_databases=True),
        concurrency=1,
        site_delay_seconds=0,
    )
    assert results[0].status == BackupStatus.COMPLETED
    assert results[0].databases == ["u1_wp"]
    assert site.databases == []
    assert site.database_count == 0


# ---------------------------------------------------------------------------
# L-02: SQLite schema concurrency default = 1 and _local_now_str naming
# ---------------------------------------------------------------------------
def test_l02_sqlite_schema_concurrency_default_is_one_and_timestamp_helper_named_accurately(tmp_path: Path) -> None:
    assert hasattr(db_mod, "_local_now_str")
    assert not hasattr(db_mod, "_utc_now_str")

    db_file = tmp_path / "l02.db"
    repo = DatabaseRepository(db_file)
    repo.close()

    conn = sqlite3.connect(str(db_file))
    try:
        cols = conn.execute("PRAGMA table_info(backup_runs)").fetchall()
        conc_col = next(c for c in cols if c[1] == "concurrency")
        assert str(conc_col[4]) == "1"
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# L-03: Python zip fallback symlink parity & documentation consistency
# ---------------------------------------------------------------------------
def test_l03_ssh_python_fallback_preserves_symlinks_without_dereferencing_and_docs_are_consistent(
    tmp_path: Path,
) -> None:
    import app.api.ssh_client as ssh_mod

    root_dir = Path(__file__).resolve().parent.parent
    assert "/tmp/whmbkp_tmp_" not in (ssh_mod.__doc__ or "")
    for doc_name in ("README.md", "README.tr.md", "CONTRIBUTING.md"):
        assert "pip-audit -r requirements-dev.txt" in (root_dir / doc_name).read_text(encoding="utf-8")
    assert "Root-only" in (root_dir / "README.md").read_text(encoding="utf-8")
    assert "unsigned" in (root_dir / "README.md").read_text(encoding="utf-8").lower()
    assert "İmzasız" in (root_dir / "README.tr.md").read_text(encoding="utf-8")

    # Exercise exact Python zip fallback command generation using POSIX remote server paths
    out_zip = tmp_path / "whmbkp_tmp_20261211_140000_abcd1234.zip"
    remote_home = "/home/demo"
    remote_tmp = "/tmp/whmbkp.testtmp01"

    captured_cmd: list[str] = []
    fake_client = MagicMock(spec=paramiko.SSHClient)

    def exec_side_effect(cmd: str, timeout: float = 120.0):
        captured_cmd.append(cmd)
        st = MagicMock()
        st.channel = MagicMock()
        st.channel.exit_status_ready.return_value = True
        st.channel.recv_exit_status.return_value = 0
        if "getent passwd" in cmd:
            st.read.side_effect = [f"{remote_home}\n".encode("utf-8"), b""]
        elif "mktemp -d" in cmd:
            st.read.side_effect = [f"{remote_tmp}\n".encode("utf-8"), b""]
        else:
            st.read.side_effect = [b"", b""]
        err = MagicMock()
        err.read.side_effect = [b""]
        return MagicMock(), st, err

    fake_client.exec_command.side_effect = exec_side_effect
    sftp = MagicMock()
    sftp.stat.return_value = MagicMock(st_size=4)
    sftp.open.return_value.__enter__.return_value.read.side_effect = [b"PK\x05\x06", b""]
    fake_client.open_sftp.return_value = sftp

    ssh = SSHBackupClient(ServerConfig(id=1, name="SSH", host="whm.example.com", username="root", ssh_enabled=True))
    ssh._client = fake_client
    ssh.backup_public_html("demo", remote_home, out_zip.name, tmp_path / "dl.part")

    compress_cmd = next(c for c in captured_cmd if "python3 -c" in c)
    # Extract the shlex-quoted Python snippet from `nice -n 19 python3 -c '<script>' <src> <dst>`
    import shlex

    tokens = shlex.split(compress_cmd)
    py_idx = tokens.index("python3") + 2
    assert tokens[py_idx - 1] == "-c"
    py_script = tokens[py_idx]
    assert "os.path.islink" in py_script
    assert "os.readlink" in py_script
    assert "stat.S_IFLNK" in py_script
    assert "followlinks=False" in py_script

    # Execute extracted script on POSIX against real symlinks to verify non-dereferencing behavior
    if os.name == "posix":
        secret_outside = tmp_path / "outside_secret.txt"
        secret_outside.write_text("TOP_SECRET_OUTSIDE_CONTENT", encoding="utf-8")
        outside_dir = tmp_path / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "secret_in_dir.txt").write_text("SHOULD_NOT_FOLLOW", encoding="utf-8")

        home = tmp_path / "home"
        pub = home / "public_html"
        pub.mkdir(parents=True)
        (pub / "index.php").write_text("<?php echo 'ok'; ?>", encoding="utf-8")
        (pub / "link_secret").symlink_to(secret_outside)
        (pub / "link_dir").symlink_to(outside_dir, target_is_directory=True)

        proc = subprocess.run(  # noqa: S603
            [sys.executable, "-c", py_script, str(pub), str(out_zip)],
            check=True,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0

        with zipfile.ZipFile(out_zip, "r") as zf:
            raw_blob = out_zip.read_bytes()
            assert b"TOP_SECRET_OUTSIDE_CONTENT" not in raw_blob
            assert b"SHOULD_NOT_FOLLOW" not in raw_blob
            names = set(zf.namelist())
            assert "public_html/index.php" in names
            assert "public_html/link_secret" in names
            assert "public_html/link_dir" in names
            link_info = zf.getinfo("public_html/link_secret")
            assert stat.S_ISLNK(link_info.external_attr >> 16)
            assert zf.read("public_html/link_secret").decode("utf-8") == str(secret_outside)


# ---------------------------------------------------------------------------
# L-04: backup_manifest.json redacts secrets inside warnings
# ---------------------------------------------------------------------------
def test_l04_backup_manifest_redacts_secrets_in_warnings(tmp_path: Path) -> None:
    secret = "ManifestWarningSecretToken_445566"
    register_secret_for_redaction(secret)

    site_dir = tmp_path / "manifest_dir"
    site_dir.mkdir()
    pub_zip = site_dir / "public_html.zip"
    with zipfile.ZipFile(pub_zip, "w") as zf:
        zf.writestr("public_html/index.html", "ok")

    res = SiteBackupResult(
        site=SiteInfo(domain="l04.example.com", username="l04"),
        status=BackupStatus.COMPLETED,
        public_html_zip=str(pub_zip),
        public_html_size=pub_zip.stat().st_size,
        total_bytes=pub_zip.stat().st_size,
        warnings=[f"Header Authorization: whm root:{secret} session token ?session=l04:{secret}"],
        verified=True,
    )
    _, manifest_path, _ = write_backup_artifacts(
        site_dir=site_dir,
        server_host="whm.example.com",
        scope=BackupScope(include_public_html=True, include_databases=False),
        result=res,
    )
    manifest_text = manifest_path.read_text(encoding="utf-8")
    assert secret not in manifest_text
    parsed = json.loads(manifest_text)
    assert "***REDACTED***" in parsed["warnings"][0]


# ---------------------------------------------------------------------------
# L-05: Dead _WHMTEST_TOKEN_RE removed & homedir listing catches only ValidationError
# ---------------------------------------------------------------------------
def test_l05_unused_token_regex_removed_and_homedir_backup_listing_catches_only_validation_error() -> None:
    assert not hasattr(logging_utils, "_WHMTEST_TOKEN_RE")

    def strict_handler(request: httpx.Request) -> httpx.Response:
        if dict(request.url.params).get("cpanel_jsonapi_module") == "Fileman":
            return httpx.Response(500, json={"metadata": {"result": 0, "reason": "Server error"}})
        return httpx.Response(404)

    srv = ServerConfig(id=1, name="WHM", host="whm.example.com", username="root")
    with WHMClient(srv, "TOKEN_L05", transport=httpx.MockTransport(strict_handler)) as client:
        assert client.list_homedir_full_backup_files("u1", strict=False) == set()
        with pytest.raises(WHMError):
            client.list_homedir_full_backup_files("u1", strict=True)


# ---------------------------------------------------------------------------
# L-06: Partial Website Backup cleanup removes folder or writes INCOMPLETE_BACKUP.txt
# ---------------------------------------------------------------------------
def test_l06_mid_site_failure_cleans_unverified_files_and_never_leaves_unmarked_backup_folder(
    tmp_path: Path, monkeypatch
) -> None:
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("public_html/index.php", "<?php echo 1; ?>")
    zip_bytes = zip_buf.getvalue()

    def whm_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        params = dict(request.url.params)
        if path.endswith("/json-api/create_user_session"):
            return httpx.Response(200, json={"data": {"url": "https://whm.example.com:2083/cpsess1/login/?session=l06:tok", "cp_security_token": "/cpsess1"}, "metadata": {"result": 1}})
        if path.endswith("/json-api/cpanel"):
            mod, func = params["cpanel_jsonapi_module"], params["cpanel_jsonapi_func"]
            if mod == "Fileman" and func == "list_files":
                return httpx.Response(200, json={"result": {"status": 1, "data": [{"file": "index.php"}]}})
            if mod == "Fileman" and func == "fileop" and params.get("op") == "compress":
                return httpx.Response(200, json={"cpanelresult": {"event": {"result": 1}, "data": [{"result": 1, "dest": "/home/l06/tmp.zip"}]}})
            if mod == "Fileman" and func == "get_file_information":
                return httpx.Response(200, json={"result": {"status": 1, "data": {"fullpath": "/home/l06/tmp.zip", "size": len(zip_bytes)}}})
            if mod == "Fileman" and func == "fileop" and params.get("op") == "unlink":
                return httpx.Response(200, json={"cpanelresult": {"event": {"result": 1}, "data": [{"result": 1}]}})
            if mod == "Mysql" and func == "list_databases":
                return httpx.Response(200, json={"result": {"status": 1, "data": [{"database": "l06_wp"}]}})
        return httpx.Response(404)

    def cpanel_handler(request: httpx.Request) -> httpx.Response:
        if "/login/" in request.url.path:
            return httpx.Response(200, text="OK")
        if "/download" in request.url.path:
            return httpx.Response(200, content=zip_bytes, headers={"Content-Type": "application/zip", "Content-Length": str(len(zip_bytes))})
        if "/getsqlbackup/" in request.url.path:
            return httpx.Response(200, content=b"<!DOCTYPE html><html>Login Error</html>", headers={"Content-Type": "text/html"})
        return httpx.Response(404)

    # A) public_html succeeds, then SQL fails -> entire aborted attempt dir removed cleanly
    eng = BackupEngine(
        server=ServerConfig(id=1, name="WHM", host="whm.example.com", username="root"),
        api_token="TOKEN_L06",
        max_retries=1,
        whm_transport=httpx.MockTransport(whm_handler),
        cpanel_transport=httpx.MockTransport(cpanel_handler),
    )
    out_dir = tmp_path / "BackupsL06"
    res = eng.run_batch(
        sites=[SiteInfo(domain="l06.example.com", username="l06")],
        target_dir=out_dir,
        scope=BackupScope(include_public_html=True, include_databases=True),
        concurrency=1,
        site_delay_seconds=0,
    )
    assert res[0].status == BackupStatus.FAILED
    assert res[0].verified is False
    assert res[0].public_html_zip == ""
    assert res[0].total_bytes == 0
    assert res[0].backup_dir == ""
    assert list(out_dir.rglob("public_html.zip")) == []
    assert list((out_dir / "l06.example.com").iterdir()) == []

    # B) If a locked file cannot be deleted, INCOMPLETE_BACKUP.txt MUST be written
    locked_dir = tmp_path / "LockedPartial"
    locked_dir.mkdir()
    locked_zip = locked_dir / "public_html.zip"
    locked_zip.write_bytes(b"locked")

    real_unlink = Path.unlink

    def blocked_unlink(self: Path, missing_ok: bool = False) -> None:
        if self == locked_zip:
            raise PermissionError("Locked by antivirus")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", blocked_unlink)
    monkeypatch.setattr(shutil, "rmtree", lambda *_a, **_kw: None)
    BackupEngine._cleanup_partial_local_files(locked_dir, reason="SQL stage failed")
    marker = locked_dir / "INCOMPLETE_BACKUP.txt"
    assert marker.is_file()
    assert "DO NOT RESTORE" in marker.read_text(encoding="utf-8")
