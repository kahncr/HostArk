"""Comprehensive automated tests for optional Full cPanel Account Backup mode."""

from __future__ import annotations

import io
import json
import shutil
import tarfile
import threading
import time
from collections import namedtuple
from pathlib import Path

import httpx

from app.engine.backup_engine import BackupEngine
from app.models import BackupMode, BackupScope, BackupStatus, ServerConfig, SiteInfo
from app.security.validators import compute_file_sha256, verify_checksums_file, verify_tar_gz_archive
from app.storage.database import DatabaseRepository

_DiskUsage = namedtuple("_DiskUsage", ["total", "used", "free"])


def _build_full_cpanel_tar_gz_bytes(username: str) -> bytes:
    """Create a realistic unmodified cPanel full account `.tar.gz` archive in memory."""
    buf = io.BytesIO()
    prefix = f"backup-12.11.2026_13-00-00_{username}"
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        files = {
            f"{prefix}/homedir/public_html/index.php": b"<?php echo 'hello'; ?>",
            f"{prefix}/homedir/public_html/.htaccess": b"RewriteEngine On\n",
            f"{prefix}/homedir/mail/example.com/info/cur/msg1": b"From: test@example.com\nSubject: Hi\n",
            f"{prefix}/mysql/{username}_wp.sql": b"-- MySQL dump\nCREATE TABLE t (id INT);\n",
            f"{prefix}/cp/{username}": f"USER={username}\nDNS=example.com\n".encode("utf-8"),
        }
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class _StubFullBackupServer:
    """Mock WHM API 1 + cPanel UAPI + cPanel SSO server for Full Account Backup tests."""

    def __init__(
        self,
        *,
        is_root: bool = True,
        reseller_acls: dict[str, int] | None = None,
        has_backup_feature: bool = True,
        user_bytes_used: int = 20 * 1024 * 1024,
        user_byte_limit: int | None = 500 * 1024 * 1024,
        server_home_avail_kib: int = 5 * 1024 * 1024,  # 5 GiB
        server_home_pct: float = 40.0,
        server_disk_denied: bool = False,
        pre_existing_by_user: dict[str, list[dict[str, object]]] | None = None,
        pending_polls_before_complete: int = 2,
        corrupt_download: bool = False,
        download_sleep_seconds: float = 0.0,
    ) -> None:
        self.is_root = is_root
        self.reseller_acls = reseller_acls if reseller_acls is not None else {
            "all": 0,
            "list-accts": 1,
            "cpanel-api": 1,
            "create-user-session": 1,
        }
        self.has_backup_feature = has_backup_feature
        self.user_bytes_used = user_bytes_used
        self.user_byte_limit = user_byte_limit
        self.server_home_avail_kib = server_home_avail_kib
        self.server_home_pct = server_home_pct
        self.server_disk_denied = server_disk_denied
        self.pre_existing_by_user = pre_existing_by_user or {}
        self.pending_polls_before_complete = pending_polls_before_complete
        self.corrupt_download = corrupt_download
        self.download_sleep_seconds = download_sleep_seconds

        self.archives_by_user: dict[str, bytes] = {}
        self.created_archive_names: dict[str, str] = {}
        self.poll_counts: dict[str, int] = {}
        self.fullbackup_calls: list[str] = []
        self.deleted_files: list[str] = []
        self.downloaded_before_complete = False
        self._active_lock = threading.Lock()
        self.active_downloads = 0
        self.max_concurrent_downloads = 0

    def _archive_for(self, user: str) -> tuple[str, bytes]:
        if user not in self.archives_by_user:
            self.archives_by_user[user] = _build_full_cpanel_tar_gz_bytes(user)
        if user not in self.created_archive_names:
            self.created_archive_names[user] = f"backup-12.11.2026_13-05-00_{user}.tar.gz"
        return self.created_archive_names[user], self.archives_by_user[user]

    def whm_handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        params = dict(request.url.params)

        if path.endswith("/json-api/myprivs"):
            privs = {"all": 1} if self.is_root else dict(self.reseller_acls)
            return httpx.Response(200, json={"data": {"privileges": [privs]}, "metadata": {"result": 1}})

        if path.endswith("/json-api/version"):
            return httpx.Response(200, json={"data": {"version": "11.134.0.78"}, "metadata": {"result": 1}})

        if path.endswith("/json-api/gethostname"):
            return httpx.Response(200, json={"data": {"hostname": "whm.example.com"}, "metadata": {"result": 1}})

        if path.endswith("/json-api/getdiskusage"):
            if self.server_disk_denied:
                return httpx.Response(
                    200,
                    json={"metadata": {"result": 0, "reason": "Access denied: basic-system-info ACL required"}},
                )
            return httpx.Response(
                200,
                json={
                    "data": {
                        "partition": [
                            {
                                "mount": "/home",
                                "filesystem": "/dev/sda2",
                                "available": self.server_home_avail_kib,
                                "used": 2 * 1024 * 1024,
                                "total": self.server_home_avail_kib + 2 * 1024 * 1024,
                                "percentage": self.server_home_pct,
                            }
                        ]
                    },
                    "metadata": {"result": 1},
                },
            )

        if path.endswith("/json-api/create_user_session"):
            user = params["user"]
            return httpx.Response(
                200,
                json={
                    "data": {
                        "url": f"https://whm.example.com:2083/cpsess111222333/login/?session={user}:tok",
                        "cp_security_token": "/cpsess111222333",
                    },
                    "metadata": {"result": 1},
                },
            )

        if path.endswith("/json-api/cpanel"):
            user = params["cpanel_jsonapi_user"]
            mod = params["cpanel_jsonapi_module"]
            func = params["cpanel_jsonapi_func"]

            if mod == "Features" and func == "has_feature":
                return httpx.Response(
                    200,
                    json={"result": {"status": 1, "data": 1 if self.has_backup_feature else 0}},
                )

            if mod == "Quota" and func in ("get_quota_info", "get_local_quota_info"):
                return httpx.Response(
                    200,
                    json={
                        "result": {
                            "status": 1,
                            "data": {
                                "bytes_used": self.user_bytes_used,
                                "byte_limit": self.user_byte_limit or 0,
                            },
                        }
                    },
                )

            if mod == "Fileman" and func == "list_files":
                pre = [
                    {"file": str(e["file"])}
                    for e in self.pre_existing_by_user.get(user, [])
                    if isinstance(e, dict) and e.get("file")
                ]
                return httpx.Response(200, json={"result": {"status": 1, "data": pre}})

            if mod == "Backup" and func == "fullbackup_to_homedir":
                self.fullbackup_calls.append(user)
                self._archive_for(user)
                self.poll_counts[user] = 0
                return httpx.Response(200, json={"result": {"status": 1, "data": {"pid": 4242}}})

            if mod == "Backup" and func == "list_backups":
                rows = list(self.pre_existing_by_user.get(user, []))
                if user in self.created_archive_names:
                    self.poll_counts[user] = self.poll_counts.get(user, 0) + 1
                    status = (
                        "inprogress"
                        if self.poll_counts[user] <= self.pending_polls_before_complete
                        else "complete"
                    )
                    rows.append(
                        {
                            "file": self.created_archive_names[user],
                            "status": status,
                            "time": 1765458300,
                            "localtime": "2026-12-11 13:05:00",
                        }
                    )
                return httpx.Response(200, json={"result": {"status": 1, "data": rows}})

            if mod == "Fileman" and func == "get_file_information":
                fname = params.get("path", "")
                if fname in self.deleted_files:
                    return httpx.Response(200, json={"result": {"status": 0, "errors": ["Not found"]}})
                arch_name, arch_bytes = self._archive_for(user)
                if fname == arch_name:
                    return httpx.Response(
                        200,
                        json={
                            "result": {
                                "status": 1,
                                "data": {
                                    "fullpath": f"/home/{user}/{fname}",
                                    "size": len(arch_bytes),
                                },
                            }
                        },
                    )
                return httpx.Response(200, json={"result": {"status": 0, "errors": ["Not found"]}})

            if mod == "Fileman" and func == "fileop" and params.get("op") == "unlink":
                self.deleted_files.append(params["sourcefiles"])
                return httpx.Response(
                    200,
                    json={"cpanelresult": {"event": {"result": 1}, "data": [{"result": 1}]}},
                )

        return httpx.Response(404, json={"metadata": {"result": 0, "reason": f"Unknown endpoint {path}"}})

    def cpanel_handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if "/login/" in path:
            return httpx.Response(200, text="OK", headers={"Set-Cookie": "cpsession=fulltok; Path=/"})
        if "/download" in path:
            file_param = request.url.params.get("file", "")
            fname = Path(file_param).name
            # Find which user owns this archive
            user = next((u for u, a in self.created_archive_names.items() if a == fname), "")
            if user and self.poll_counts.get(user, 0) <= self.pending_polls_before_complete:
                self.downloaded_before_complete = True

            with self._active_lock:
                self.active_downloads += 1
                self.max_concurrent_downloads = max(self.max_concurrent_downloads, self.active_downloads)
            try:
                if self.download_sleep_seconds > 0:
                    time.sleep(self.download_sleep_seconds)
                if self.corrupt_download:
                    payload = b"CORRUPT_NOT_GZIP_BYTES" * 10
                    return httpx.Response(
                        200,
                        content=payload,
                        headers={"Content-Type": "application/gzip", "Content-Length": str(len(payload))},
                    )
                arch_bytes = self.archives_by_user[user]
                return httpx.Response(
                    200,
                    content=arch_bytes,
                    headers={"Content-Type": "application/gzip", "Content-Length": str(len(arch_bytes))},
                )
            finally:
                with self._active_lock:
                    self.active_downloads -= 1
        return httpx.Response(404)


def test_full_account_backup_waits_for_completion_downloads_unmodified_verifies_and_cleans_only_own_archive(
    tmp_path: Path,
) -> None:
    pre_existing_name = "backup-01.01.2026_00-00-00_resuser.tar.gz"
    stub = _StubFullBackupServer(
        is_root=False,  # Test authorized Reseller path
        server_disk_denied=True,  # Reseller without basic-system-info warns gracefully
        pre_existing_by_user={
            "resuser": [{"file": pre_existing_name, "status": "complete", "time": 1704067200}]
        },
        pending_polls_before_complete=2,
    )
    db = DatabaseRepository(tmp_path / "full.db")
    try:
        srv = db.save_server(ServerConfig(id=None, name="Reseller WHM", host="whm.example.com", username="reseller"))
        secret_token = "SECRET_FULL_TOKEN_987654"
        engine = BackupEngine(
            server=srv,
            api_token=secret_token,
            db=db,
            max_retries=1,
            whm_transport=httpx.MockTransport(stub.whm_handler),
            cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
            full_backup_poll_interval=0.01,
            full_backup_stability_seconds=0.01,
            full_backup_timeout=10.0,
        )
        results = engine.run_batch(
            sites=[SiteInfo(domain="client.example.com", username="resuser", disk_used="20M", disk_used_mb=20.0)],
            target_dir=tmp_path / "Backups",
            scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
            concurrency=1,
            site_delay_seconds=0,
        )

        assert len(results) == 1
        res = results[0]
        assert res.status == BackupStatus.COMPLETED
        assert res.verified is True
        assert res.backup_mode == BackupMode.FULL_ACCOUNT
        assert res.remote_archive_cleaned is True
        # MUST NOT download before server-side creation finishes
        assert stub.downloaded_before_complete is False
        assert stub.poll_counts["resuser"] >= 3

        # Downloaded .tar.gz must match server bytes identically (unmodified)
        local_archive = Path(res.full_backup_archive)
        assert local_archive.is_file()
        assert local_archive.name == stub.created_archive_names["resuser"]
        assert local_archive.read_bytes() == stub.archives_by_user["resuser"]
        members, _ = verify_tar_gz_archive(local_archive)
        assert members == 5

        # ONLY app-created archive deleted; pre-existing user archive NEVER deleted
        assert stub.deleted_files == [stub.created_archive_names["resuser"]]
        assert pre_existing_name not in stub.deleted_files

        # Verify checksums.sha256, backup_manifest.json, and RESTORE.txt
        bdir = Path(res.backup_dir)
        ok, issues = verify_checksums_file(bdir)
        assert ok is True and issues == []

        manifest_text = (bdir / "backup_manifest.json").read_text(encoding="utf-8")
        assert secret_token not in manifest_text
        manifest = json.loads(manifest_text)
        assert manifest["backup"]["backup_mode"] == "full_account"
        assert manifest["backup"]["includes_sensitive_account_data"] is True
        assert manifest["backup"]["remote_temp_archive_cleaned"] is True
        assert "sensitive_data_notice" in manifest
        assert "integrity_disclaimer" in manifest
        assert manifest["files"][0]["type"] == "full_cpanel_account_archive"
        assert manifest["files"][0]["sha256"] == compute_file_sha256(local_archive)

        restore_text = (bdir / "RESTORE.txt").read_text(encoding="utf-8")
        assert secret_token not in restore_text
        assert "restorepkg" in restore_text
        assert "SENSITIVE DATA NOTICE" in restore_text
        assert "NOT PERFORMED" in restore_text

        # History persistence check
        history = db.list_history(limit=10)
        assert len(history) == 1
        assert history[0].extra["backup_mode"] == "full_account"
        assert history[0].extra["remote_archive_cleaned"] is True
    finally:
        db.close()


def test_full_account_backup_enforces_strict_sequential_execution(tmp_path: Path) -> None:
    stub = _StubFullBackupServer(pending_polls_before_complete=0, download_sleep_seconds=0.05)
    srv = ServerConfig(id=1, name="Root WHM", host="whm.example.com", username="root")
    engine = BackupEngine(
        server=srv,
        api_token="TOKEN_SEQ_12345",
        whm_transport=httpx.MockTransport(stub.whm_handler),
        cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
        full_backup_poll_interval=0.01,
        full_backup_stability_seconds=0.0,
        full_backup_timeout=10.0,
    )
    sites = [
        SiteInfo(domain="one.example.com", username="user1", disk_used="10M", disk_used_mb=10.0),
        SiteInfo(domain="two.example.com", username="user2", disk_used="10M", disk_used_mb=10.0),
    ]
    # Even if caller passes concurrency=4, Full Account Backup MUST lock workers=1
    results = engine.run_batch(
        sites=sites,
        target_dir=tmp_path / "Backups",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        concurrency=4,
        site_delay_seconds=0,
    )
    assert len(results) == 2
    assert all(r.status == BackupStatus.COMPLETED for r in results)
    assert stub.max_concurrent_downloads == 1


def test_full_account_backup_stops_safely_on_missing_permissions_or_disabled_feature(tmp_path: Path) -> None:
    srv = ServerConfig(id=1, name="Reseller", host="whm.example.com", username="reseller")

    # 1) Missing create-user-session ACL
    stub_no_acl = _StubFullBackupServer(
        is_root=False,
        reseller_acls={"all": 0, "list-accts": 1, "cpanel-api": 1, "create-user-session": 0},
    )
    eng1 = BackupEngine(
        server=srv,
        api_token="TOKEN_ACL_123",
        whm_transport=httpx.MockTransport(stub_no_acl.whm_handler),
        cpanel_transport=httpx.MockTransport(stub_no_acl.cpanel_handler),
        full_backup_poll_interval=0.01,
        full_backup_stability_seconds=0.0,
    )
    res1 = eng1.run_batch(
        sites=[SiteInfo(domain="noacl.example.com", username="noacl")],
        target_dir=tmp_path / "Backups1",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
    )
    assert res1[0].status == BackupStatus.FAILED
    assert "create-user-session" in res1[0].error_message
    assert stub_no_acl.fullbackup_calls == []

    # 2) Disabled cPanel `backup` feature on target account
    stub_no_feat = _StubFullBackupServer(is_root=True, has_backup_feature=False)
    eng2 = BackupEngine(
        server=srv,
        api_token="TOKEN_FEAT_123",
        whm_transport=httpx.MockTransport(stub_no_feat.whm_handler),
        cpanel_transport=httpx.MockTransport(stub_no_feat.cpanel_handler),
        full_backup_poll_interval=0.01,
        full_backup_stability_seconds=0.0,
    )
    res2 = eng2.run_batch(
        sites=[SiteInfo(domain="nofeat.example.com", username="nofeat")],
        target_dir=tmp_path / "Backups2",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
    )
    assert res2[0].status == BackupStatus.FAILED
    assert "backup" in res2[0].error_message.lower()
    assert stub_no_feat.fullbackup_calls == []


def test_full_account_backup_enforces_user_quota_server_disk_and_local_disk_checks(
    tmp_path: Path, monkeypatch
) -> None:
    srv = ServerConfig(id=1, name="Root", host="whm.example.com", username="root")

    # 1) Insufficient user quota (480 MiB used / 500 MiB limit -> only 20 MiB remaining)
    stub_quota = _StubFullBackupServer(
        user_bytes_used=480 * 1024 * 1024,
        user_byte_limit=500 * 1024 * 1024,
    )
    eng_q = BackupEngine(
        server=srv,
        api_token="TOKEN_Q_123",
        whm_transport=httpx.MockTransport(stub_quota.whm_handler),
        cpanel_transport=httpx.MockTransport(stub_quota.cpanel_handler),
        full_backup_poll_interval=0.01,
    )
    res_q = eng_q.run_batch(
        sites=[SiteInfo(domain="quota.example.com", username="quser")],
        target_dir=tmp_path / "BackupsQ",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
    )
    assert res_q[0].status == BackupStatus.FAILED
    assert "kota" in res_q[0].error_message.lower()
    assert stub_quota.fullbackup_calls == []

    # 2) Insufficient server partition disk space (/home 99% full / 10 MiB free)
    stub_srv_disk = _StubFullBackupServer(
        server_home_avail_kib=10 * 1024,
        server_home_pct=99.0,
    )
    eng_s = BackupEngine(
        server=srv,
        api_token="TOKEN_S_123",
        whm_transport=httpx.MockTransport(stub_srv_disk.whm_handler),
        cpanel_transport=httpx.MockTransport(stub_srv_disk.cpanel_handler),
        full_backup_poll_interval=0.01,
    )
    res_s = eng_s.run_batch(
        sites=[SiteInfo(domain="srvdisk.example.com", username="suser")],
        target_dir=tmp_path / "BackupsS",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
    )
    assert res_s[0].status == BackupStatus.FAILED
    assert "sunucu disk" in res_s[0].error_message.lower()
    assert stub_srv_disk.fullbackup_calls == []

    # 3) Insufficient local disk space
    stub_local = _StubFullBackupServer()
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: _DiskUsage(total=100, used=95, free=5 * 1024 * 1024))
    eng_l = BackupEngine(
        server=srv,
        api_token="TOKEN_L_123",
        whm_transport=httpx.MockTransport(stub_local.whm_handler),
        cpanel_transport=httpx.MockTransport(stub_local.cpanel_handler),
        full_backup_poll_interval=0.01,
    )
    res_l = eng_l.run_batch(
        sites=[SiteInfo(domain="localdisk.example.com", username="luser")],
        target_dir=tmp_path / "BackupsL",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
    )
    assert res_l[0].status == BackupStatus.FAILED
    assert "yerel disk" in res_l[0].error_message.lower()
    assert stub_local.fullbackup_calls == []


def test_full_account_backup_corrupt_download_fails_and_keeps_remote_archive_untouched(tmp_path: Path) -> None:
    stub = _StubFullBackupServer(pending_polls_before_complete=0, corrupt_download=True)
    srv = ServerConfig(id=1, name="Root", host="whm.example.com", username="root")
    engine = BackupEngine(
        server=srv,
        api_token="TOKEN_CORRUPT_123",
        max_retries=1,
        whm_transport=httpx.MockTransport(stub.whm_handler),
        cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
        full_backup_poll_interval=0.01,
        full_backup_stability_seconds=0.0,
    )
    results = engine.run_batch(
        sites=[SiteInfo(domain="corrupt.example.com", username="cuser")],
        target_dir=tmp_path / "Backups",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
    )
    assert results[0].status == BackupStatus.FAILED
    assert results[0].verified is False
    # Remote archive MUST NOT be deleted when download/verification failed
    assert stub.deleted_files == []
    assert list((tmp_path / "Backups").rglob("*.part")) == []


def test_full_account_backup_blocks_when_another_backup_is_already_in_progress(tmp_path: Path) -> None:
    stub = _StubFullBackupServer(
        pre_existing_by_user={
            "busyuser": [{"file": "backup-12.11.2026_12-59-00_busyuser.tar.gz", "status": "inprogress"}]
        }
    )
    srv = ServerConfig(id=1, name="Root", host="whm.example.com", username="root")
    engine = BackupEngine(
        server=srv,
        api_token="TOKEN_BUSY_123",
        whm_transport=httpx.MockTransport(stub.whm_handler),
        cpanel_transport=httpx.MockTransport(stub.cpanel_handler),
        full_backup_poll_interval=0.01,
    )
    results = engine.run_batch(
        sites=[SiteInfo(domain="busy.example.com", username="busyuser")],
        target_dir=tmp_path / "Backups",
        scope=BackupScope(mode=BackupMode.FULL_ACCOUNT),
        site_delay_seconds=0,
    )
    assert results[0].status == BackupStatus.FAILED
    assert stub.fullbackup_calls == []
