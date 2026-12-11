"""Unit tests for SQLite persistence layer."""

from __future__ import annotations

from pathlib import Path

from app.models import BackupStatus, ServerConfig, SiteBackupResult, SiteInfo, TransportMode
from app.storage.database import DatabaseRepository


def test_server_crud_and_settings(tmp_path: Path) -> None:
    db = DatabaseRepository(tmp_path / "test.db")
    try:
        srv = ServerConfig(
            id=None,
            name="Prod WHM",
            host="whm.example.com",
            whm_port=2087,
            cpanel_port=2083,
            username="root",
            transport_mode=TransportMode.API,
        )
        saved = db.save_server(srv)
        assert saved.id is not None

        servers = db.list_servers()
        assert len(servers) == 1
        assert servers[0].name == "Prod WHM"

        saved.name = "Prod WHM Updated"
        db.save_server(saved)
        assert db.get_server(saved.id).name == "Prod WHM Updated"

        db.set_setting("concurrency", "3")
        assert db.get_setting("concurrency") == "3"

        db.delete_server(saved.id)
        assert db.list_servers() == []
    finally:
        db.close()


def test_history_and_last_successful_backup_excludes_failures(tmp_path: Path) -> None:
    db = DatabaseRepository(tmp_path / "history.db")
    try:
        srv = db.save_server(ServerConfig(id=None, name="WHM1", host="whm1.example.com", username="root"))
        run_id = db.create_backup_run(
            server_id=srv.id,
            server_name=srv.name,
            scope="public_html + SQL",
            concurrency=2,
            target_dir=str(tmp_path / "Backups"),
            total_sites=2,
        )

        site_ok = SiteInfo(domain="ok.example.com", username="okuser")
        site_fail = SiteInfo(domain="fail.example.com", username="failuser")

        db.record_site_backup(
            run_id,
            srv.id,
            srv.name,
            "public_html + SQL",
            SiteBackupResult(
                site=site_ok,
                status=BackupStatus.COMPLETED,
                backup_dir=str(tmp_path / "Backups/ok.example.com/2026-12-11_13-00"),
                total_bytes=4096,
                sql_files=["db1.sql"],
                started_at="2026-12-11 13:00:00",
                finished_at="2026-12-11 13:01:00",
                verified=True,
            ),
        )
        db.record_site_backup(
            run_id,
            srv.id,
            srv.name,
            "public_html + SQL",
            SiteBackupResult(
                site=site_fail,
                status=BackupStatus.FAILED,
                error_message="Bağlantı kesildi",
                started_at="2026-12-11 13:00:00",
                finished_at="2026-12-11 13:01:30",
                verified=False,
            ),
        )
        db.finish_backup_run(run_id, completed_sites=1, failed_sites=1, total_bytes=4096, status="Kısmen Tamamlandı")

        last_map = db.get_last_successful_backups(srv.id)
        assert last_map == {"ok.example.com": "2026-12-11 13:01:00"}
        assert "fail.example.com" not in last_map

        hist = db.list_history(search="fail.example.com")
        assert len(hist) == 1
        assert hist[0].status == BackupStatus.FAILED.value
    finally:
        db.close()
