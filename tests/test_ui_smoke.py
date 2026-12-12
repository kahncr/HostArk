"""Headless PySide6 UI smoke & interaction tests."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import QProgressBar

from app.models import BackupMode, BackupStatus, ServerConfig, SiteInfo
from app.storage.database import DatabaseRepository
from app.ui.history_dialog import HistoryDialog
from app.ui.main_window import MainWindow
from app.ui.server_dialog import ServerDialog


class _MemoryCredentials:
    def __init__(self) -> None:
        self._store: dict[str, str] = {}

    def backend_description(self) -> str:
        return "InMemoryTestKeyring"

    def set_secret(self, key: str, value: str) -> None:
        self._store[key] = value

    def get_secret(self, key: str) -> str | None:
        return self._store.get(key)

    def delete_secret(self, key: str) -> None:
        self._store.pop(key, None)


def test_main_window_controls_selection_filtering_and_progress_bars(qtbot, tmp_path: Path) -> None:
    db = DatabaseRepository(tmp_path / "ui.db")
    creds = _MemoryCredentials()
    srv = db.save_server(ServerConfig(id=None, name="Staging WHM", host="whm.staging.local", username="root"))
    creds.set_secret(srv.keyring_token_key, "TEST_TOKEN_123456")

    win = MainWindow(db=db, credentials=creds)
    qtbot.addWidget(win)
    win.show()

    # Verify defaults: Website Backup mode, public_html + SQL, .sql.gz OFF, concurrency 1, delay 2
    assert win.current_backup_mode() == BackupMode.WEBSITE
    assert win.full_backup_warn_lbl.isVisible() is False
    assert win.scope_public_html_chk.isChecked() is True
    assert win.scope_sql_chk.isChecked() is True
    assert win.scope_compress_sql_chk.isChecked() is False
    assert win.concurrency_spin.value() == 1
    assert win.site_delay_spin.value() == 2

    # Verify all required action buttons exist in default TR locale
    assert win.add_server_btn.text() == "Sunucu Ekle"
    assert win.refresh_sites_btn.text() == "Siteleri Yenile"
    assert win.select_all_btn.text() == "Tümünü Seç"
    assert win.backup_selected_btn.text() == "Seçilenleri Yedekle"
    assert win.backup_all_btn.text() == "Tüm Siteleri Yedekle"
    assert win.retry_failed_btn.text() == "Başarısızları Tekrar Dene"
    assert win.stop_btn.text() == "İşlemi Durdur"
    assert win.open_dir_btn.text() == "Yedekleme Klasörünü Aç"

    # Load sites into the table
    sites = [
        SiteInfo(domain="alpha.com", username="alpha", disk_used="120M", disk_used_mb=120.0, database_count=2),
        SiteInfo(domain="beta.com", username="beta", disk_used="450M", disk_used_mb=450.0, database_count=1, suspended=True),
        SiteInfo(domain="gamma.org", username="gamma", disk_used="80M", disk_used_mb=80.0, database_count=0, status=BackupStatus.FAILED),
    ]
    win.set_sites(sites)

    assert win.kpi_total.text() == "3"
    assert win.site_table.rowCount() == 3
    for row in range(3):
        widget = win.site_table.cellWidget(row, win.COL_PROGRESS)
        assert isinstance(widget, QProgressBar)

    # Select All toggle
    win.select_all_btn.click()
    assert win.kpi_selected.text() == "3"
    assert win.backup_selected_btn.isEnabled() is True
    assert win.select_all_btn.text() == "Seçimi Temizle"

    # Search filter
    win.search_edit.setText("beta")
    assert win.site_table.rowCount() == 1
    assert "beta.com" in win.site_table.item(0, win.COL_DOMAIN).text()
    win.search_edit.clear()
    assert win.site_table.rowCount() == 3

    # Scope toggles: disabling both disables backup start buttons; disabling SQL disables .sql.gz
    win.scope_public_html_chk.setChecked(False)
    win.scope_sql_chk.setChecked(False)
    assert win.scope_compress_sql_chk.isEnabled() is False
    assert win.backup_selected_btn.isEnabled() is False
    assert win.backup_all_btn.isEnabled() is False
    win.scope_sql_chk.setChecked(True)
    assert win.scope_compress_sql_chk.isEnabled() is True
    assert win.current_scope().label == "Yalnızca SQL"
    assert win.backup_selected_btn.isEnabled() is True

    # Optional .sql.gz compression persistence
    win.scope_compress_sql_chk.setChecked(True)
    assert win.current_scope().compress_sql is True
    assert db.get_setting("scope_compress_sql") == "1"

    # Backup mode switching: Website Backup <-> Full Account Backup
    win.concurrency_spin.setValue(3)
    full_idx = win.backup_mode_combo.findData(BackupMode.FULL_ACCOUNT.value)
    assert full_idx >= 0
    win.backup_mode_combo.setCurrentIndex(full_idx)
    assert win.current_backup_mode() == BackupMode.FULL_ACCOUNT
    assert win.current_scope().mode == BackupMode.FULL_ACCOUNT
    assert win.full_backup_warn_lbl.isVisible() is True
    assert win.concurrency_spin.value() == 1
    assert win.concurrency_spin.isEnabled() is False
    assert win.scope_public_html_chk.isEnabled() is False
    assert win.scope_sql_chk.isEnabled() is False
    assert win.scope_compress_sql_chk.isEnabled() is False

    # Switch back to Website Backup -> restores concurrency and hides warning
    web_idx = win.backup_mode_combo.findData(BackupMode.WEBSITE.value)
    win.backup_mode_combo.setCurrentIndex(web_idx)
    assert win.current_backup_mode() == BackupMode.WEBSITE
    assert win.full_backup_warn_lbl.isVisible() is False
    assert win.concurrency_spin.value() == 3
    assert win.concurrency_spin.isEnabled() is True

    # Live TR <-> EN language switching & persistence
    en_idx = win.lang_combo.findData("en")
    win.lang_combo.setCurrentIndex(en_idx)
    assert win.add_server_btn.text() == "Add Server"
    assert win.backup_selected_btn.text() == "Backup Selected"
    assert db.get_setting("language") == "en"

    # Open ServerDialog and HistoryDialog in EN without crashing
    srv_dlg = ServerDialog(server=srv, existing_token="TEST_TOKEN_123456", parent=win)
    qtbot.addWidget(srv_dlg)
    assert srv_dlg.host_edit.text() == "whm.staging.local"
    assert srv_dlg.windowTitle() == "WHM Server Settings"

    hist_dlg = HistoryDialog(db=db, parent=win)
    qtbot.addWidget(hist_dlg)
    assert hist_dlg.table.columnCount() == 10
    assert hist_dlg.windowTitle() == "Backup History (SQLite)"

    # Restore TR cleanly
    tr_idx = win.lang_combo.findData("tr")
    win.lang_combo.setCurrentIndex(tr_idx)
    assert win.add_server_btn.text() == "Sunucu Ekle"

    win.close()


def test_queued_worker_delivers_payload_safely_on_main_thread(qtbot) -> None:
    from app.engine.workers import ServerTestWorker
    from app.models import PrivilegeInfo

    class _FakeTestWorker(ServerTestWorker):
        def _run_work(self) -> None:
            privs = PrivilegeInfo(
                username="reseller_demo",
                is_root=False,
                role_label="Reseller",
                privileges={"list-accts": True, "cpanel-api": True, "create-user-session": True},
                whm_version="11.134.0.78",
                hostname="whm.example.com",
            )
            self._post("succeeded", privs, "")

    srv = ServerConfig(id=1, name="WHM", host="whm.example.com", username="reseller_demo")
    worker = _FakeTestWorker(srv, "TOKEN_123456")
    received: list[PrivilegeInfo] = []
    worker.succeeded.connect(lambda p, _s: received.append(p))

    with qtbot.waitSignal(worker.finished, timeout=3000):
        worker.start()

    assert len(received) == 1
    assert received[0].role_label == "Reseller"
    assert received[0].can_list_accounts is True


def test_ui_polish_empty_state_colored_logs_theme_and_tr_en_overflow(qtbot, tmp_path: Path) -> None:
    from PySide6.QtWidgets import QApplication, QCheckBox, QPushButton, QStyle

    from app.ui.theme import DARK_STYLESHEET, DesktopConsoleStyle, apply_app_theme, get_app_icon

    app = QApplication.instance()
    assert app is not None
    apply_app_theme(app)
    assert app.styleSheet() == DARK_STYLESHEET
    assert DesktopConsoleStyle().pixelMetric(QStyle.PixelMetric.PM_IndicatorWidth) == 16
    assert not get_app_icon().isNull()

    db = DatabaseRepository(tmp_path / "polish.db")
    creds = _MemoryCredentials()
    win = MainWindow(db=db, credentials=creds)
    qtbot.addWidget(win)
    win.resize(1120, 680)
    win.show()
    app.processEvents()

    # 1. Empty table state: no server configured (TR & EN)
    assert win.empty_table_lbl.isVisible() is True
    assert "Sunucu Ekle" in win.empty_table_lbl.text()

    win.lang_combo.setCurrentIndex(win.lang_combo.findData("en"))
    assert win.empty_table_lbl.isVisible() is True
    assert "Add Server" in win.empty_table_lbl.text()
    assert "Ready" in win.statusBar().currentMessage()

    # 2. Server configured, sites not loaded yet
    srv = db.save_server(ServerConfig(id=None, name="WHM-01", host="whm.example.com", username="root"))
    creds.set_secret(srv.keyring_token_key, "TEST_TOKEN_123456")
    win._reload_servers(select_server_id=srv.id)
    assert win.empty_table_lbl.isVisible() is True
    assert "Refresh Sites" in win.empty_table_lbl.text()

    # 3. Sites loaded -> empty state hides; non-matching search -> shows filter empty state
    win.set_sites([SiteInfo(domain="alpha.example.com", username="alpha", disk_used="100M", disk_used_mb=100.0)])
    assert win.empty_table_lbl.isVisible() is False

    win.search_edit.setText("nonexistent-domain-xyz")
    assert win.site_table.rowCount() == 0
    assert win.empty_table_lbl.isVisible() is True
    assert "No sites match" in win.empty_table_lbl.text()
    win.search_edit.clear()
    assert win.empty_table_lbl.isVisible() is False

    # 4. Monospace font and controlled level-based coloring in live logs
    assert win.log_view.font().fixedPitch() is True
    win.log_view.clear()
    win._append_log_line("12:00:01", "INFO", "info message")
    win._append_log_line("12:00:02", "WARNING", "warn message")
    win._append_log_line("12:00:03", "ERROR", "error message")
    plain = win.log_view.toPlainText()
    assert "[12:00:01] [INFO   ] info message" in plain
    assert "[12:00:02] [WARNING] warn message" in plain
    assert "[12:00:03] [ERROR  ] error message" in plain

    # Verify distinct foreground colors were applied to level blocks
    block_colors: list[str] = []
    doc = win.log_view.document()
    for i in range(doc.blockCount()):
        block = doc.findBlockByNumber(i)
        it = block.begin()
        colors_in_block = {it.fragment().charFormat().foreground().color().name().lower() for _ in [0] if not it.atEnd()}
        while not it.atEnd():
            colors_in_block.add(it.fragment().charFormat().foreground().color().name().lower())
            it += 1
        block_colors.append(",".join(sorted(colors_in_block)))
    assert len(set(block_colors)) == 3

    # 5. No button/checkbox text clipping or control collision in both TR and EN
    for lang in ("tr", "en"):
        win.lang_combo.setCurrentIndex(win.lang_combo.findData(lang))
        for mode in (BackupMode.WEBSITE.value, BackupMode.FULL_ACCOUNT.value):
            win.backup_mode_combo.setCurrentIndex(win.backup_mode_combo.findData(mode))
            app.processEvents()
            win.resize(max(1360, win.sizeHint().width() + 40), 840)
            app.processEvents()
            for cls in (QPushButton, QCheckBox):
                for widget in win.findChildren(cls):
                    if widget.isVisible() and widget.text():
                        text_w = widget.fontMetrics().horizontalAdvance(widget.text())
                        assert widget.width() >= text_w + 8, (
                            f"Text clipped in lang={lang} mode={mode}: {widget.text()!r} "
                            f"(widget={widget.width()} < text={text_w})"
                        )
            assert win.backup_mode_combo.geometry().right() < win.scope_lbl.geometry().left()
            badge_text_w = win.conn_status_badge.fontMetrics().horizontalAdvance(win.conn_status_badge.text())
            assert win.conn_status_badge.width() >= badge_text_w + 8

    win.close()


