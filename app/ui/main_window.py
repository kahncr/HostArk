"""Main desktop window for HostArk (TR/EN localized)."""

from __future__ import annotations

import logging
import queue
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices, QKeySequence, QShortcut, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.config import (
    APP_NAME,
    APP_VERSION,
    DEFAULT_CONCURRENCY,
    DEFAULT_LANGUAGE,
    DEFAULT_SITE_DELAY_SECONDS,
    MAX_CONCURRENCY,
    MAX_SITE_DELAY_SECONDS,
    MIN_CONCURRENCY,
    MIN_SITE_DELAY_SECONDS,
    UNKNOWN_WHM_VERSION,
    get_default_backup_dir,
)
from app.engine.workers import BackupRunWorker, ServerTestWorker, SiteFetchWorker
from app.i18n import get_language, set_language, tr, translate_scope, translate_status
from app.models import (
    BackupMode,
    BackupProgressEvent,
    BackupScope,
    BackupStatus,
    PrivilegeInfo,
    ServerConfig,
    SiteBackupResult,
    SiteInfo,
)
from app.security.credentials import CredentialStore
from app.security.logging_utils import CallbackLogHandler, configure_logging
from app.security.validators import format_bytes, format_duration, format_speed
from app.storage.database import DatabaseRepository
from app.ui.history_dialog import HistoryDialog
from app.ui.server_dialog import ServerDialog
from app.ui.theme import get_monospace_font

logger = logging.getLogger("whm_backup.ui")


class _LogBridge(QObject):
    """Thread-safe queue-backed Qt bridge for forwarding redacted log records to the UI."""

    _wake = Signal()
    entry_received = Signal(str, str, str)  # emitted strictly on main thread

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._queue: queue.Queue[tuple[str, str, str]] = queue.Queue()
        self._wake.connect(self._drain, Qt.ConnectionType.QueuedConnection)

    def push(self, ts: str, level: str, message: str) -> None:
        self._queue.put((ts, level, message))
        try:
            self._wake.emit()
        except RuntimeError:
            pass

    def _drain(self) -> None:
        while True:
            try:
                ts, level, message = self._queue.get_nowait()
            except queue.Empty:
                break
            self.entry_received.emit(ts, level, message)


class _SortableItem(QTableWidgetItem):
    """QTableWidgetItem supporting numeric sort keys via UserRole+1."""

    def __lt__(self, other: QTableWidgetItem) -> bool:
        left_val = self.data(Qt.ItemDataRole.UserRole + 1)
        right_val = other.data(Qt.ItemDataRole.UserRole + 1)
        if left_val is not None and right_val is not None:
            return left_val < right_val
        return super().__lt__(other)


class MainWindow(QMainWindow):
    """Primary management console for HostArk."""

    COL_CHECK = 0
    COL_DOMAIN = 1
    COL_USER = 2
    COL_DISK = 3
    COL_DBS = 4
    COL_LAST = 5
    COL_STATUS = 6
    COL_PROGRESS = 7

    def __init__(
        self,
        db: DatabaseRepository | None = None,
        credentials: CredentialStore | None = None,
    ) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} v{APP_VERSION}")
        self.resize(1360, 840)
        self.setMinimumSize(1120, 680)

        self.db = db or DatabaseRepository()
        self.credentials = credentials or CredentialStore()

        # Restore persisted language before building UI
        saved_lang = self.db.get_setting("language", DEFAULT_LANGUAGE)
        set_language(saved_lang)

        self._servers: list[ServerConfig] = []
        self._sites: list[SiteInfo] = []
        self._sites_by_domain: dict[str, SiteInfo] = {}
        self._selected_domains: set[str] = set()
        self._failed_domains: set[str] = set()
        self._row_by_domain: dict[str, int] = {}
        self._progress_bars: dict[str, QProgressBar] = {}
        self._current_privs: PrivilegeInfo | None = None
        self._saved_website_concurrency: int = DEFAULT_CONCURRENCY

        self._fetch_worker: SiteFetchWorker | None = None
        self._test_worker: ServerTestWorker | None = None
        self._backup_worker: BackupRunWorker | None = None
        self._is_backing_up = False
        self._populating_table = False

        # Setup redacted live log forwarding
        configure_logging()
        self._log_bridge = _LogBridge(self)
        self._log_bridge.entry_received.connect(self._append_log_line)
        self._log_handler = CallbackLogHandler(self._log_bridge.push)
        logging.getLogger("whm_backup").addHandler(self._log_handler)

        self._build_ui()
        self._load_persisted_settings()
        self._apply_translations()
        self._reload_servers()
        self._update_button_states()

        logger.info("%s v%s ready. Keyring: %s", APP_NAME, APP_VERSION, self.credentials.backend_description())

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(8)

        root.addWidget(self._build_server_bar())
        root.addWidget(self._build_kpi_strip())
        root.addWidget(self._build_controls_bar())
        root.addWidget(self._build_overall_progress_bar())

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self._build_site_table_panel())
        splitter.addWidget(self._build_log_panel())
        splitter.setStretchFactor(0, 7)
        splitter.setStretchFactor(1, 3)
        root.addWidget(splitter, 1)

        self.statusBar().showMessage(tr("status_ready"))

        toggle_shortcut = QShortcut(QKeySequence(Qt.Key.Key_Space), self.site_table)
        toggle_shortcut.activated.connect(self._toggle_highlighted_rows)

    def _build_server_bar(self) -> QFrame:
        frame = QFrame()
        frame.setObjectName("panel")
        layout = QHBoxLayout(frame)
        layout.setContentsMargins(10, 7, 10, 7)
        layout.setSpacing(6)

        self.server_lbl = QLabel()
        self.server_lbl.setObjectName("sectionTitle")
        self.server_combo = QComboBox()
        self.server_combo.setMinimumWidth(140)
        self.server_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.server_combo.currentIndexChanged.connect(self._on_server_changed)

        self.add_server_btn = QPushButton()
        self.add_server_btn.clicked.connect(self._on_add_server)

        self.edit_server_btn = QPushButton()
        self.edit_server_btn.clicked.connect(self._on_edit_server)

        self.delete_server_btn = QPushButton()
        self.delete_server_btn.clicked.connect(self._on_delete_server)

        self.test_conn_btn = QPushButton()
        self.test_conn_btn.clicked.connect(self._on_test_current_server)

        self.history_btn = QPushButton()
        self.history_btn.clicked.connect(self._on_open_history)

        self.lang_combo = QComboBox()
        self.lang_combo.setFixedWidth(64)
        self.lang_combo.addItem("TR", "tr")
        self.lang_combo.addItem("EN", "en")
        idx = self.lang_combo.findData(get_language())
        if idx >= 0:
            self.lang_combo.setCurrentIndex(idx)
        self.lang_combo.currentIndexChanged.connect(self._on_language_changed)

        self.conn_status_badge = QLabel()
        self.conn_status_badge.setObjectName("statusBadgeOffline")

        layout.addWidget(self.server_lbl)
        layout.addWidget(self.server_combo, 1)
        layout.addWidget(self.add_server_btn)
        layout.addWidget(self.edit_server_btn)
        layout.addWidget(self.delete_server_btn)
        layout.addWidget(self.test_conn_btn)
        layout.addWidget(self.history_btn)
        layout.addWidget(self.lang_combo)
        layout.addSpacing(2)
        layout.addWidget(self.conn_status_badge)
        return frame

    def _make_kpi_cell(self, initial: str, value_obj_name: str = "kpiValue") -> tuple[QFrame, QLabel, QLabel]:
        cell = QFrame()
        cell.setObjectName("kpiCell")
        vbox = QVBoxLayout(cell)
        vbox.setContentsMargins(10, 6, 10, 6)
        vbox.setSpacing(2)
        t_lbl = QLabel()
        t_lbl.setObjectName("kpiLabel")
        v_lbl = QLabel(initial)
        v_lbl.setObjectName(value_obj_name)
        vbox.addWidget(t_lbl)
        vbox.addWidget(v_lbl)
        return cell, t_lbl, v_lbl

    def _build_kpi_strip(self) -> QWidget:
        container = QWidget()
        layout = QHBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        c1, self.kpi_total_lbl, self.kpi_total = self._make_kpi_cell("0")
        c2, self.kpi_selected_lbl, self.kpi_selected = self._make_kpi_cell("0")
        c3, self.kpi_completed_lbl, self.kpi_completed = self._make_kpi_cell("0", "kpiValueSuccess")
        c4, self.kpi_failed_lbl, self.kpi_failed = self._make_kpi_cell("0", "kpiValueError")
        c5, self.kpi_downloaded_lbl, self.kpi_downloaded = self._make_kpi_cell("0 B")
        c6, self.kpi_speed_lbl, self.kpi_speed = self._make_kpi_cell("0 B/s")
        c7, self.kpi_eta_lbl, self.kpi_eta = self._make_kpi_cell("--:--")

        for cell in (c1, c2, c3, c4, c5, c6, c7):
            layout.addWidget(cell, 1)
        return container

    def _build_controls_bar(self) -> QFrame:
        frame = QFrame()
        frame.setObjectName("panel")
        outer = QVBoxLayout(frame)
        outer.setContentsMargins(10, 8, 10, 8)
        outer.setSpacing(7)

        # Row 1: Target directory
        row1 = QHBoxLayout()
        row1.setSpacing(6)

        self.dir_lbl = QLabel()
        self.dir_lbl.setObjectName("sectionTitle")
        self.target_dir_edit = QLineEdit()
        self.target_dir_edit.setReadOnly(True)

        self.browse_dir_btn = QPushButton()
        self.browse_dir_btn.clicked.connect(self._on_choose_backup_dir)

        self.open_dir_btn = QPushButton()
        self.open_dir_btn.clicked.connect(self._on_open_backup_dir)

        row1.addWidget(self.dir_lbl)
        row1.addWidget(self.target_dir_edit, 1)
        row1.addWidget(self.browse_dir_btn)
        row1.addWidget(self.open_dir_btn)
        outer.addLayout(row1)

        # Row 2: Backup Mode, Website Scope (+ optional .sql.gz), Concurrency, Delay
        row2 = QHBoxLayout()
        row2.setSpacing(7)

        self.mode_lbl = QLabel()
        self.mode_lbl.setObjectName("sectionTitle")
        self.backup_mode_combo = QComboBox()
        self.backup_mode_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.backup_mode_combo.setMinimumContentsLength(22)
        self.backup_mode_combo.setMinimumWidth(210)
        self.backup_mode_combo.setMaximumWidth(350)
        self.backup_mode_combo.addItem("", BackupMode.WEBSITE.value)
        self.backup_mode_combo.addItem("", BackupMode.FULL_ACCOUNT.value)
        self.backup_mode_combo.setCurrentIndex(0)  # Default: Website Backup
        self.backup_mode_combo.currentIndexChanged.connect(self._on_backup_mode_changed)

        self.scope_lbl = QLabel()
        self.scope_lbl.setObjectName("sectionTitle")
        self.scope_public_html_chk = QCheckBox()
        self.scope_public_html_chk.setChecked(True)
        self.scope_public_html_chk.toggled.connect(self._on_scope_changed)

        self.scope_sql_chk = QCheckBox()
        self.scope_sql_chk.setChecked(True)
        self.scope_sql_chk.toggled.connect(self._on_scope_changed)

        self.scope_compress_sql_chk = QCheckBox()
        self.scope_compress_sql_chk.setChecked(False)  # OFF by default
        self.scope_compress_sql_chk.toggled.connect(self._on_scope_changed)

        self.conc_lbl = QLabel()
        self.conc_lbl.setObjectName("sectionTitle")
        self.concurrency_spin = QSpinBox()
        self.concurrency_spin.setRange(MIN_CONCURRENCY, MAX_CONCURRENCY)
        self.concurrency_spin.setValue(DEFAULT_CONCURRENCY)
        self.concurrency_spin.setFixedWidth(64)
        self.concurrency_spin.valueChanged.connect(self._on_concurrency_changed)

        self.delay_lbl = QLabel()
        self.delay_lbl.setObjectName("sectionTitle")
        self.site_delay_spin = QSpinBox()
        self.site_delay_spin.setRange(MIN_SITE_DELAY_SECONDS, MAX_SITE_DELAY_SECONDS)
        self.site_delay_spin.setValue(DEFAULT_SITE_DELAY_SECONDS)
        self.site_delay_spin.setFixedWidth(74)
        self.site_delay_spin.valueChanged.connect(self._on_site_delay_changed)

        row2.addWidget(self.mode_lbl)
        row2.addWidget(self.backup_mode_combo, 3)
        row2.addSpacing(4)
        row2.addWidget(self.scope_lbl)
        row2.addWidget(self.scope_public_html_chk)
        row2.addWidget(self.scope_sql_chk)
        row2.addWidget(self.scope_compress_sql_chk)
        row2.addStretch(1)
        row2.addWidget(self.conc_lbl)
        row2.addWidget(self.concurrency_spin)
        row2.addSpacing(4)
        row2.addWidget(self.delay_lbl)
        row2.addWidget(self.site_delay_spin)
        outer.addLayout(row2)

        # Conditional slim warning strip (visible ONLY in Full Account Backup mode)
        self.full_backup_warn_lbl = QLabel()
        self.full_backup_warn_lbl.setObjectName("fullBackupWarnBanner")
        self.full_backup_warn_lbl.setWordWrap(True)
        self.full_backup_warn_lbl.setVisible(False)
        outer.addWidget(self.full_backup_warn_lbl)

        # Row 3: Action buttons
        row3 = QHBoxLayout()
        row3.setSpacing(6)

        self.refresh_sites_btn = QPushButton()
        self.refresh_sites_btn.clicked.connect(self._on_refresh_sites)

        self.select_all_btn = QPushButton()
        self.select_all_btn.clicked.connect(self._on_toggle_select_all)

        self.backup_selected_btn = QPushButton()
        self.backup_selected_btn.setObjectName("primaryBtn")
        self.backup_selected_btn.clicked.connect(self._on_backup_selected)

        self.backup_all_btn = QPushButton()
        self.backup_all_btn.clicked.connect(self._on_backup_all)

        self.retry_failed_btn = QPushButton()
        self.retry_failed_btn.setObjectName("warnBtn")
        self.retry_failed_btn.clicked.connect(self._on_retry_failed)

        self.stop_btn = QPushButton()
        self.stop_btn.setObjectName("dangerBtn")
        self.stop_btn.clicked.connect(self._on_stop_backup)

        row3.addWidget(self.refresh_sites_btn)
        row3.addWidget(self.select_all_btn)
        row3.addSpacing(8)
        row3.addWidget(self.backup_selected_btn)
        row3.addWidget(self.backup_all_btn)
        row3.addWidget(self.retry_failed_btn)
        row3.addStretch()
        row3.addWidget(self.stop_btn)
        outer.addLayout(row3)

        return frame

    def _build_overall_progress_bar(self) -> QFrame:
        frame = QFrame()
        frame.setObjectName("panel")
        layout = QHBoxLayout(frame)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(10)

        self.overall_lbl = QLabel()
        self.overall_lbl.setObjectName("sectionTitle")
        self.overall_progress = QProgressBar()
        self.overall_progress.setRange(0, 100)
        self.overall_progress.setValue(0)
        self.overall_progress.setFormat("%p%")

        self.overall_detail_lbl = QLabel()
        self.overall_detail_lbl.setObjectName("mutedLabel")
        self.overall_detail_lbl.setMinimumWidth(230)
        self.overall_detail_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        layout.addWidget(self.overall_lbl)
        layout.addWidget(self.overall_progress, 1)
        layout.addWidget(self.overall_detail_lbl)
        return frame

    def _build_site_table_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)

        self.search_edit = QLineEdit()
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_site_filters)

        self.filter_combo = QComboBox()
        self.filter_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.filter_combo.setMinimumWidth(190)
        self.filter_combo.addItem("", "all")
        self.filter_combo.addItem("", "selected")
        self.filter_combo.addItem("", "active")
        self.filter_combo.addItem("", "suspended")
        self.filter_combo.addItem("", "completed")
        self.filter_combo.addItem("", "failed")
        self.filter_combo.currentIndexChanged.connect(self._apply_site_filters)

        self.visible_count_lbl = QLabel()
        self.visible_count_lbl.setObjectName("mutedLabel")
        self.visible_count_lbl.setMinimumWidth(84)
        self.visible_count_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        filter_row.addWidget(self.search_edit, 1)
        filter_row.addWidget(self.filter_combo)
        filter_row.addWidget(self.visible_count_lbl)
        layout.addLayout(filter_row)

        self.site_table = QTableWidget(0, 8)
        self.site_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.site_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.site_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.site_table.setAlternatingRowColors(True)
        self.site_table.verticalHeader().setVisible(False)
        self.site_table.verticalHeader().setDefaultSectionSize(32)
        self.site_table.setSortingEnabled(False)
        self.site_table.itemChanged.connect(self._on_table_item_changed)

        # Clean, understated empty-table message centered across full viewport width
        viewport_layout = QVBoxLayout(self.site_table.viewport())
        viewport_layout.setContentsMargins(24, 16, 24, 16)
        self.empty_table_lbl = QLabel()
        self.empty_table_lbl.setObjectName("tableEmptyState")
        self.empty_table_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_table_lbl.setWordWrap(True)
        self.empty_table_lbl.setMinimumHeight(44)
        self.empty_table_lbl.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        viewport_layout.addStretch()
        viewport_layout.addWidget(self.empty_table_lbl)
        viewport_layout.addStretch()

        header = self.site_table.horizontalHeader()
        header.setHighlightSections(False)
        header.setSectionResizeMode(self.COL_CHECK, QHeaderView.ResizeMode.Fixed)
        self.site_table.setColumnWidth(self.COL_CHECK, 38)
        header.setSectionResizeMode(self.COL_DOMAIN, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(self.COL_USER, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(self.COL_DISK, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(self.COL_DBS, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(self.COL_LAST, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(self.COL_STATUS, QHeaderView.ResizeMode.Interactive)
        self.site_table.setColumnWidth(self.COL_STATUS, 168)
        header.setSectionResizeMode(self.COL_PROGRESS, QHeaderView.ResizeMode.Fixed)
        self.site_table.setColumnWidth(self.COL_PROGRESS, 152)

        layout.addWidget(self.site_table, 1)
        return panel

    def _build_log_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 4, 0, 0)
        layout.setSpacing(4)

        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        self.logs_lbl = QLabel()
        self.logs_lbl.setObjectName("sectionTitle")
        self.clear_logs_btn = QPushButton()
        self.clear_logs_btn.setObjectName("subtleBtn")
        self.clear_logs_btn.clicked.connect(lambda: self.log_view.clear())
        top.addWidget(self.logs_lbl)
        top.addStretch()
        top.addWidget(self.clear_logs_btn)
        layout.addLayout(top)

        self.log_view = QPlainTextEdit()
        self.log_view.setObjectName("logView")
        self.log_view.setFont(get_monospace_font(12))
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(4000)
        layout.addWidget(self.log_view, 1)
        return panel

    # ------------------------------------------------------------------
    # Localization (TR / EN)
    # ------------------------------------------------------------------
    def _on_language_changed(self) -> None:
        lang = self.lang_combo.currentData() or DEFAULT_LANGUAGE
        set_language(lang)
        self.db.set_setting("language", get_language())
        self._apply_translations()
        self._render_site_table()
        self._refresh_connection_badge_text()

    def _apply_translations(self) -> None:
        self.server_lbl.setText(tr("whm_server"))
        self.add_server_btn.setText(tr("add_server"))
        self.edit_server_btn.setText(tr("edit"))
        self.delete_server_btn.setText(tr("delete"))
        self.test_conn_btn.setText(tr("test_connection"))
        self.history_btn.setText(tr("history"))

        self.kpi_total_lbl.setText(tr("kpi_total"))
        self.kpi_selected_lbl.setText(tr("kpi_selected"))
        self.kpi_completed_lbl.setText(tr("kpi_completed"))
        self.kpi_failed_lbl.setText(tr("kpi_failed"))
        self.kpi_downloaded_lbl.setText(tr("kpi_downloaded"))
        self.kpi_speed_lbl.setText(tr("kpi_speed"))
        self.kpi_eta_lbl.setText(tr("kpi_eta"))

        self.dir_lbl.setText(tr("target_dir"))
        self.browse_dir_btn.setText(tr("choose_folder"))
        self.open_dir_btn.setText(tr("open_backup_dir"))
        self.mode_lbl.setText(tr("backup_mode"))
        self.backup_mode_combo.setItemText(0, tr("mode_website"))
        self.backup_mode_combo.setItemText(1, tr("mode_full_account"))
        self.full_backup_warn_lbl.setText(tr("mode_full_warn_banner"))
        self.scope_lbl.setText(tr("scope"))
        self.scope_public_html_chk.setText(tr("scope_public_html"))
        self.scope_sql_chk.setText(tr("scope_sql"))
        self.scope_compress_sql_chk.setText(tr("scope_compress_sql"))
        self.scope_compress_sql_chk.setToolTip(tr("scope_compress_sql_tip"))
        self.conc_lbl.setText(tr("concurrency"))
        is_full = self.current_backup_mode() == BackupMode.FULL_ACCOUNT
        self.concurrency_spin.setToolTip(tr("concurrency_locked_full_tip" if is_full else "concurrency_tip"))
        self.delay_lbl.setText(tr("delay"))
        self.site_delay_spin.setSuffix(tr("delay_suffix"))
        self.site_delay_spin.setToolTip(tr("delay_tip"))

        self.refresh_sites_btn.setText(tr("refresh_sites"))
        self._update_select_all_label()
        self.backup_selected_btn.setText(tr("backup_selected"))
        self.backup_all_btn.setText(tr("backup_all"))
        self.retry_failed_btn.setText(tr("retry_failed"))
        self.stop_btn.setText(tr("stop_backup"))

        self.overall_lbl.setText(tr("overall_progress"))
        if not self._is_backing_up and self.overall_progress.value() == 0:
            self.overall_detail_lbl.setText(tr("waiting"))
            current_status = self.statusBar().currentMessage()
            if not current_status or current_status in (tr("status_ready", lang="tr"), tr("status_ready", lang="en")):
                self.statusBar().showMessage(tr("status_ready"))

        self.search_edit.setPlaceholderText(tr("search_placeholder"))
        filter_keys = [
            "filter_all",
            "filter_selected",
            "filter_active",
            "filter_suspended",
            "filter_completed",
            "filter_failed",
        ]
        for idx, key in enumerate(filter_keys):
            self.filter_combo.setItemText(idx, tr(key))

        self.site_table.setHorizontalHeaderLabels(
            [
                "",
                tr("col_domain"),
                tr("col_user"),
                tr("col_disk"),
                tr("col_dbs"),
                tr("col_last"),
                tr("col_status"),
                tr("col_progress"),
            ]
        )
        self.logs_lbl.setText(tr("live_logs"))
        self.clear_logs_btn.setText(tr("clear_logs"))
        self.visible_count_lbl.setText(tr("visible_sites", visible=self.site_table.rowCount(), total=len(self._sites)))
        self._update_empty_table_state()

    def _refresh_connection_badge_text(self) -> None:
        if self._current_privs is not None:
            ver = self._current_privs.whm_version or UNKNOWN_WHM_VERSION
            if self._current_privs.missing_required_acls:
                self._set_connection_badge(
                    tr("badge_missing_privs", role=self._current_privs.role_label),
                    "statusBadgeWarn",
                )
            else:
                self._set_connection_badge(
                    tr("badge_connected", role=self._current_privs.role_label, version=ver),
                    "statusBadgeOk",
                )
            return
        srv = self.current_server()
        if srv:
            role = srv.detected_role or tr("role_unknown")
            self._set_connection_badge(tr("badge_selected_unrefreshed", role=role), "statusBadgeOffline")
        else:
            self._set_connection_badge(tr("badge_no_server"), "statusBadgeOffline")

    # ------------------------------------------------------------------
    # Settings & Server Management
    # ------------------------------------------------------------------
    def _load_persisted_settings(self) -> None:
        saved_dir = self.db.get_setting("backup_dir", str(get_default_backup_dir()))
        self.target_dir_edit.setText(saved_dir)

        try:
            conc = int(self.db.get_setting("concurrency", str(DEFAULT_CONCURRENCY)))
            clamped = max(MIN_CONCURRENCY, min(MAX_CONCURRENCY, conc))
            self._saved_website_concurrency = clamped
            self.concurrency_spin.setValue(clamped)
        except ValueError:
            self._saved_website_concurrency = DEFAULT_CONCURRENCY
            self.concurrency_spin.setValue(DEFAULT_CONCURRENCY)

        try:
            delay = int(self.db.get_setting("site_delay_seconds", str(DEFAULT_SITE_DELAY_SECONDS)))
            self.site_delay_spin.setValue(max(MIN_SITE_DELAY_SECONDS, min(MAX_SITE_DELAY_SECONDS, delay)))
        except ValueError:
            self.site_delay_spin.setValue(DEFAULT_SITE_DELAY_SECONDS)

        pub = self.db.get_setting("scope_public_html", "1") == "1"
        sql = self.db.get_setting("scope_sql", "1") == "1"
        compress_sql = self.db.get_setting("scope_compress_sql", "0") == "1"  # OFF by default
        if not pub and not sql:
            pub, sql = True, True
        self.scope_public_html_chk.setChecked(pub)
        self.scope_sql_chk.setChecked(sql)
        self.scope_compress_sql_chk.setChecked(compress_sql)

        # Always default to Website Backup on startup for safety
        self.backup_mode_combo.setCurrentIndex(0)
        self.full_backup_warn_lbl.setVisible(False)

    def _reload_servers(self, select_server_id: int | None = None) -> None:
        self._servers = self.db.list_servers()
        self.server_combo.blockSignals(True)
        self.server_combo.clear()
        for srv in self._servers:
            role_tag = f" [{srv.detected_role}]" if srv.detected_role else ""
            self.server_combo.addItem(f"{srv.name} ({srv.host}:{srv.whm_port}){role_tag}", srv.id)

        target_id = select_server_id
        if target_id is None:
            saved_id = self.db.get_setting("last_server_id", "")
            target_id = int(saved_id) if saved_id.isdigit() else None

        if target_id is not None:
            idx = self.server_combo.findData(target_id)
            if idx >= 0:
                self.server_combo.setCurrentIndex(idx)
        self.server_combo.blockSignals(False)
        self._on_server_changed()

    def current_server(self) -> ServerConfig | None:
        srv_id = self.server_combo.currentData()
        if srv_id is None:
            return None
        for srv in self._servers:
            if srv.id == srv_id:
                return srv
        return None

    def _on_server_changed(self) -> None:
        srv = self.current_server()
        self._current_privs = None
        if srv and srv.id is not None:
            self.db.set_setting("last_server_id", str(srv.id))
        self._refresh_connection_badge_text()
        self._update_empty_table_state()
        self._update_button_states()

    def _set_connection_badge(self, text: str, style_name: str) -> None:
        self.conn_status_badge.setText(text)
        self.conn_status_badge.setObjectName(style_name)
        self.conn_status_badge.style().unpolish(self.conn_status_badge)
        self.conn_status_badge.style().polish(self.conn_status_badge)

    def _on_add_server(self) -> None:
        dlg = ServerDialog(parent=self)
        if dlg.exec() != ServerDialog.DialogCode.Accepted:
            return
        cfg, token, ssh_secret = dlg.get_result()
        saved = self.db.save_server(cfg)
        try:
            self.credentials.set_secret(saved.keyring_token_key, token)
            if ssh_secret:
                self.credentials.set_secret(saved.keyring_ssh_secret_key, ssh_secret)
        except Exception as exc:
            QMessageBox.critical(self, tr("keyring_error"), str(exc))
            return
        logger.info("Added WHM server: %s (%s:%d)", saved.name, saved.host, saved.whm_port)
        self._reload_servers(select_server_id=saved.id)

    def _on_edit_server(self) -> None:
        srv = self.current_server()
        if not srv:
            return
        token = ""
        ssh_secret = ""
        try:
            token = self.credentials.get_secret(srv.keyring_token_key) or ""
            ssh_secret = self.credentials.get_secret(srv.keyring_ssh_secret_key) or ""
        except Exception as exc:
            QMessageBox.warning(self, tr("keyring_warning"), str(exc))

        dlg = ServerDialog(server=srv, existing_token=token, existing_ssh_secret=ssh_secret, parent=self)
        if dlg.exec() != ServerDialog.DialogCode.Accepted:
            return
        cfg, new_token, new_ssh_secret = dlg.get_result()
        saved = self.db.save_server(cfg)
        try:
            self.credentials.set_secret(saved.keyring_token_key, new_token)
            if new_ssh_secret:
                self.credentials.set_secret(saved.keyring_ssh_secret_key, new_ssh_secret)
        except Exception as exc:
            QMessageBox.critical(self, tr("keyring_error"), str(exc))
            return
        logger.info("Updated WHM server: %s", saved.name)
        self._reload_servers(select_server_id=saved.id)

    def _on_delete_server(self) -> None:
        srv = self.current_server()
        if not srv or srv.id is None:
            return
        ans = QMessageBox.question(
            self,
            tr("confirm_delete_title"),
            tr("confirm_delete_body", name=srv.name, host=srv.host),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        self.credentials.delete_secret(srv.keyring_token_key)
        self.credentials.delete_secret(srv.keyring_ssh_secret_key)
        self.db.delete_server(srv.id)
        logger.info("Deleted server profile: %s", srv.name)
        self._sites = []
        self._sites_by_domain = {}
        self._selected_domains.clear()
        self._failed_domains.clear()
        self._render_site_table()
        self._reload_servers()

    def _load_server_secrets(self, srv: ServerConfig) -> tuple[str, str | None]:
        token = self.credentials.get_secret(srv.keyring_token_key)
        if not token:
            raise ValueError(
                f"WHM API token not found in OS keyring for '{srv.name}'. Please re-save it via Edit."
            )
        ssh_secret = self.credentials.get_secret(srv.keyring_ssh_secret_key) if srv.ssh_enabled else None
        return token, ssh_secret

    def _on_test_current_server(self) -> None:
        srv = self.current_server()
        if not srv:
            return
        try:
            token, ssh_secret = self._load_server_secrets(srv)
        except Exception as exc:
            QMessageBox.warning(self, tr("token_not_found"), str(exc))
            return

        self.test_conn_btn.setEnabled(False)
        self._set_connection_badge(tr("badge_testing"), "statusBadgeWarn")
        self.statusBar().showMessage(tr("status_testing", host=srv.host, port=srv.whm_port))

        if self._test_worker is not None:
            self._test_worker.detach()
        self._test_worker = ServerTestWorker(srv, token, ssh_secret, parent=self)
        self._test_worker.succeeded.connect(self._on_quick_test_ok)
        self._test_worker.failed.connect(self._on_quick_test_fail)
        self._test_worker.finished.connect(self._update_button_states)
        self._test_worker.start()

    def _on_quick_test_ok(self, privs: PrivilegeInfo, ssh_summary: str) -> None:
        self._current_privs = privs
        ver = privs.whm_version or UNKNOWN_WHM_VERSION
        srv = self.current_server()
        if srv is not None:
            srv.detected_role = privs.role_label
            srv.whm_version = ver
            if srv.id is not None:
                self.db.update_server_test_info(srv.id, privs.role_label, ver)
        active_count = sum(1 for v in privs.privileges.values() if v)
        if privs.missing_required_acls:
            self._set_connection_badge(tr("badge_missing_privs", role=privs.role_label), "statusBadgeWarn")
            missing = "\n• ".join(privs.missing_required_acls)
            text = tr(
                "conn_warn_body",
                role=privs.role_label,
                version=ver,
                acl_count=active_count,
                missing=missing,
            )
            title = tr("conn_warn_title")
            QTimer.singleShot(0, lambda t=text, ti=title: QMessageBox.warning(self, ti, t))
        else:
            self._set_connection_badge(
                tr("badge_connected", role=privs.role_label, version=ver),
                "statusBadgeOk",
            )
            msg = tr(
                "conn_ok_body",
                hostname=privs.hostname,
                role=privs.role_label,
                username=privs.username,
                acl_count=active_count,
                version=ver,
            )
            if ssh_summary:
                msg += f"\n{ssh_summary}"
            title = tr("conn_ok_title")
            QTimer.singleShot(0, lambda m=msg, ti=title: QMessageBox.information(self, ti, m))
        logger.info("Connection test OK: %s (%s, WHM %s, %d ACLs)", privs.hostname, privs.role_label, ver, active_count)
        self.statusBar().showMessage(tr("status_connected", hostname=privs.hostname, role=privs.role_label))

    def _on_quick_test_fail(self, err: str) -> None:
        self._set_connection_badge(tr("badge_conn_error"), "statusBadgeOffline")
        logger.error("Connection test failed: %s", err)
        title = tr("conn_fail_title")
        QTimer.singleShot(0, lambda e=err, ti=title: QMessageBox.critical(self, ti, e))
        self.statusBar().showMessage(tr("status_conn_failed"))

    # ------------------------------------------------------------------
    # Site Discovery & Table Management
    # ------------------------------------------------------------------
    def _on_refresh_sites(self) -> None:
        srv = self.current_server()
        if not srv:
            QMessageBox.information(self, tr("no_server_title"), tr("no_server_body"))
            return
        try:
            token, _ = self._load_server_secrets(srv)
        except Exception as exc:
            QMessageBox.warning(self, tr("token_error"), str(exc))
            return

        self.refresh_sites_btn.setEnabled(False)
        self._set_connection_badge(tr("badge_fetching"), "statusBadgeWarn")
        logger.info("[%s] Refreshing accessible cPanel sites...", srv.name)

        if self._fetch_worker is not None:
            self._fetch_worker.request_cancel()
            self._fetch_worker.detach()
        self._fetch_worker = SiteFetchWorker(srv, token, self.db, parent=self)
        self._fetch_worker.progress_status.connect(lambda msg: self.statusBar().showMessage(msg))
        self._fetch_worker.succeeded.connect(self._on_sites_loaded)
        self._fetch_worker.failed.connect(self._on_sites_failed)
        self._fetch_worker.finished.connect(self._update_button_states)
        self._fetch_worker.start()

    def _on_sites_loaded(self, privs: PrivilegeInfo, sites: list[SiteInfo]) -> None:
        self._current_privs = privs
        ver = privs.whm_version or UNKNOWN_WHM_VERSION
        srv = self.current_server()
        if srv is not None:
            srv.detected_role = privs.role_label
            srv.whm_version = ver
        self.set_sites(sites)

        if privs.missing_required_acls:
            self._set_connection_badge(tr("badge_limited_privs", role=privs.role_label), "statusBadgeWarn")
            logger.warning("Missing WHM ACLs detected: %s", ", ".join(privs.missing_required_acls))
        else:
            self._set_connection_badge(
                tr("badge_connected", role=privs.role_label, version=ver),
                "statusBadgeOk",
            )

        logger.info("Loaded %d accessible sites (%s, WHM %s).", len(sites), privs.role_label, ver)
        self.statusBar().showMessage(tr("status_sites_listed", count=len(sites), hostname=privs.hostname))

    def _on_sites_failed(self, err: str) -> None:
        self._set_connection_badge(tr("badge_conn_error"), "statusBadgeOffline")
        logger.error("Failed to list sites: %s", err)
        title = tr("sites_fail_title")
        QTimer.singleShot(0, lambda e=err, ti=title: QMessageBox.critical(self, ti, e))
        self.statusBar().showMessage(tr("status_sites_failed"))

    def set_sites(self, sites: list[SiteInfo]) -> None:
        """Populate the in-memory site list and refresh the table and KPIs."""
        self._sites = list(sites)
        self._sites_by_domain = {s.domain: s for s in self._sites}
        self._selected_domains &= set(self._sites_by_domain.keys())
        self._failed_domains &= set(self._sites_by_domain.keys())
        self._render_site_table()
        self._update_kpis()
        self._update_button_states()

    def _filtered_sites(self) -> list[SiteInfo]:
        query = self.search_edit.text().strip().lower()
        filt = self.filter_combo.currentData() or "all"
        out: list[SiteInfo] = []
        for s in self._sites:
            if query and query not in s.domain.lower() and query not in s.username.lower():
                continue
            if filt == "selected" and s.domain not in self._selected_domains:
                continue
            if filt == "active" and s.suspended:
                continue
            if filt == "suspended" and not s.suspended:
                continue
            if filt == "completed" and s.status != BackupStatus.COMPLETED:
                continue
            if filt == "failed" and s.status != BackupStatus.FAILED:
                continue
            out.append(s)
        return out

    def _apply_site_filters(self) -> None:
        self._render_site_table()

    def _update_empty_table_state(self) -> None:
        if not hasattr(self, "empty_table_lbl"):
            return
        if self.site_table.rowCount() > 0:
            self.empty_table_lbl.setVisible(False)
            return
        if self.current_server() is None:
            self.empty_table_lbl.setText(tr("empty_table_no_server"))
        elif not self._sites:
            self.empty_table_lbl.setText(tr("empty_table_not_loaded"))
        else:
            self.empty_table_lbl.setText(tr("empty_table_no_match"))
        self.empty_table_lbl.setVisible(True)

    def _render_site_table(self) -> None:
        visible = self._filtered_sites()
        self._populating_table = True
        self.site_table.setRowCount(0)
        self._row_by_domain.clear()
        self._progress_bars.clear()

        self.site_table.setRowCount(len(visible))
        for row_idx, site in enumerate(visible):
            self._row_by_domain[site.domain] = row_idx

            chk_item = QTableWidgetItem()
            chk_item.setFlags(
                Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsUserCheckable
            )
            chk_item.setCheckState(
                Qt.CheckState.Checked if site.domain in self._selected_domains else Qt.CheckState.Unchecked
            )
            chk_item.setData(Qt.ItemDataRole.UserRole, site.domain)
            self.site_table.setItem(row_idx, self.COL_CHECK, chk_item)

            domain_text = tr("suspended_tag", domain=site.domain) if site.suspended else site.domain
            dom_item = QTableWidgetItem(domain_text)
            dom_item.setData(Qt.ItemDataRole.UserRole, site.domain)
            if site.suspended:
                dom_item.setForeground(QColor("#D29922"))
            self.site_table.setItem(row_idx, self.COL_DOMAIN, dom_item)

            self.site_table.setItem(row_idx, self.COL_USER, QTableWidgetItem(site.username))

            disk_item = _SortableItem(site.disk_used)
            disk_item.setData(Qt.ItemDataRole.UserRole + 1, site.disk_used_mb)
            disk_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            disk_item.setToolTip(tr("disk_tooltip", used=site.disk_used, limit=site.disk_limit))
            self.site_table.setItem(row_idx, self.COL_DISK, disk_item)

            db_text = "?" if site.database_query_error else str(site.database_count)
            db_item = _SortableItem(db_text)
            db_item.setData(Qt.ItemDataRole.UserRole + 1, site.database_count)
            db_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if site.databases:
                db_item.setToolTip(tr("dbs_tooltip", dbs="\n".join(site.databases)))
            elif site.database_query_error:
                db_item.setToolTip(tr("dbs_error_tooltip", err=site.database_query_error))
            self.site_table.setItem(row_idx, self.COL_DBS, db_item)

            last_item = QTableWidgetItem(site.last_backup_at or tr("never"))
            last_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if not site.last_backup_at:
                last_item.setForeground(QColor("#8B949E"))
            self.site_table.setItem(row_idx, self.COL_LAST, last_item)

            status_item = QTableWidgetItem(translate_status(site.status))
            self._style_status_item(status_item, site.status, site.status_detail)
            self.site_table.setItem(row_idx, self.COL_STATUS, status_item)

            pbar = QProgressBar()
            pbar.setObjectName("tableProgress")
            pbar.setRange(0, 100)
            pbar.setValue(site.progress)
            pbar.setFormat("%p%")
            self._style_progress_bar(pbar, site.status)
            self.site_table.setCellWidget(row_idx, self.COL_PROGRESS, pbar)
            self._progress_bars[site.domain] = pbar

        self._populating_table = False
        self.visible_count_lbl.setText(tr("visible_sites", visible=len(visible), total=len(self._sites)))
        self._update_select_all_label()
        self._update_empty_table_state()

    @staticmethod
    def _style_status_item(item: QTableWidgetItem, status: BackupStatus, detail: str) -> None:
        item.setText(translate_status(status))
        item.setToolTip(detail or translate_status(status))
        if status == BackupStatus.COMPLETED:
            item.setForeground(QColor("#3FB950"))
        elif status == BackupStatus.FAILED:
            item.setForeground(QColor("#F85149"))
        elif status in (BackupStatus.RUNNING, BackupStatus.VERIFYING, BackupStatus.CLEANING):
            item.setForeground(QColor("#58A6FF"))
        elif status in (BackupStatus.QUEUED, BackupStatus.CANCELLED):
            item.setForeground(QColor("#D29922"))
        else:
            item.setForeground(QColor("#8B949E"))

    @staticmethod
    def _style_progress_bar(pbar: QProgressBar, status: BackupStatus) -> None:
        if status == BackupStatus.COMPLETED:
            pbar.setStyleSheet("QProgressBar::chunk { background-color: #238636; }")
        elif status == BackupStatus.FAILED:
            pbar.setStyleSheet("QProgressBar::chunk { background-color: #DA3633; }")
        elif status == BackupStatus.CANCELLED:
            pbar.setStyleSheet("QProgressBar::chunk { background-color: #9E6A03; }")
        else:
            pbar.setStyleSheet("")

    def _on_table_item_changed(self, item: QTableWidgetItem) -> None:
        if self._populating_table or item.column() != self.COL_CHECK:
            return
        domain = item.data(Qt.ItemDataRole.UserRole)
        if not domain:
            return
        if item.checkState() == Qt.CheckState.Checked:
            self._selected_domains.add(domain)
        else:
            self._selected_domains.discard(domain)
        self._update_kpis()
        self._update_select_all_label()
        self._update_button_states()

    def _toggle_highlighted_rows(self) -> None:
        rows = sorted({idx.row() for idx in self.site_table.selectedIndexes()})
        if not rows:
            return
        all_checked = all(
            self.site_table.item(r, self.COL_CHECK).checkState() == Qt.CheckState.Checked
            for r in rows
            if self.site_table.item(r, self.COL_CHECK)
        )
        new_state = Qt.CheckState.Unchecked if all_checked else Qt.CheckState.Checked
        for r in rows:
            item = self.site_table.item(r, self.COL_CHECK)
            if item:
                item.setCheckState(new_state)

    def _on_toggle_select_all(self) -> None:
        visible = self._filtered_sites()
        if not visible:
            return
        visible_domains = {s.domain for s in visible}
        all_selected = visible_domains.issubset(self._selected_domains)
        if all_selected:
            self._selected_domains -= visible_domains
        else:
            self._selected_domains |= visible_domains
        self._render_site_table()
        self._update_kpis()
        self._update_button_states()

    def _update_select_all_label(self) -> None:
        visible = self._filtered_sites()
        if visible and {s.domain for s in visible}.issubset(self._selected_domains):
            self.select_all_btn.setText(tr("clear_selection"))
        else:
            self.select_all_btn.setText(tr("select_all"))

    # ------------------------------------------------------------------
    # Backup Scope, Folder & Execution Controls
    # ------------------------------------------------------------------
    def current_backup_mode(self) -> BackupMode:
        raw = self.backup_mode_combo.currentData()
        if raw == BackupMode.FULL_ACCOUNT.value:
            return BackupMode.FULL_ACCOUNT
        return BackupMode.WEBSITE

    def current_scope(self) -> BackupScope:
        mode = self.current_backup_mode()
        if mode == BackupMode.FULL_ACCOUNT:
            return BackupScope(
                mode=BackupMode.FULL_ACCOUNT,
                include_public_html=True,
                include_databases=True,
                compress_sql=False,
            )
        include_sql = self.scope_sql_chk.isChecked()
        return BackupScope(
            mode=BackupMode.WEBSITE,
            include_public_html=self.scope_public_html_chk.isChecked(),
            include_databases=include_sql,
            compress_sql=include_sql and self.scope_compress_sql_chk.isChecked(),
        )

    def _on_backup_mode_changed(self) -> None:
        is_full = self.current_backup_mode() == BackupMode.FULL_ACCOUNT
        self.full_backup_warn_lbl.setVisible(is_full)
        self.concurrency_spin.blockSignals(True)
        if is_full:
            self.concurrency_spin.setValue(1)
            self.concurrency_spin.setToolTip(tr("concurrency_locked_full_tip"))
        else:
            self.concurrency_spin.setValue(self._saved_website_concurrency)
            self.concurrency_spin.setToolTip(tr("concurrency_tip"))
        self.concurrency_spin.blockSignals(False)
        self._update_button_states()

    def _on_scope_changed(self) -> None:
        self.db.set_setting("scope_public_html", "1" if self.scope_public_html_chk.isChecked() else "0")
        self.db.set_setting("scope_sql", "1" if self.scope_sql_chk.isChecked() else "0")
        self.db.set_setting("scope_compress_sql", "1" if self.scope_compress_sql_chk.isChecked() else "0")
        self._update_button_states()

    def _on_concurrency_changed(self, value: int) -> None:
        if self.current_backup_mode() == BackupMode.WEBSITE:
            self._saved_website_concurrency = value
            self.db.set_setting("concurrency", str(value))

    def _on_site_delay_changed(self, value: int) -> None:
        self.db.set_setting("site_delay_seconds", str(value))

    def _on_choose_backup_dir(self) -> None:
        current = self.target_dir_edit.text().strip() or str(get_default_backup_dir())
        chosen = QFileDialog.getExistingDirectory(self, tr("choose_dir_title"), current)
        if chosen:
            self.target_dir_edit.setText(chosen)
            self.db.set_setting("backup_dir", chosen)
            logger.info("Backup target directory updated: %s", chosen)

    def _on_open_backup_dir(self) -> None:
        target = Path(self.target_dir_edit.text().strip() or str(get_default_backup_dir()))
        target.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(target.resolve())))

    def _on_open_history(self) -> None:
        dlg = HistoryDialog(self.db, parent=self)
        dlg.exec()

    def _on_backup_selected(self) -> None:
        targets = [s for s in self._sites if s.domain in self._selected_domains]
        if not targets:
            QMessageBox.information(self, tr("no_site_selected_title"), tr("no_site_selected_body"))
            return
        self._start_backup_batch(targets)

    def _on_backup_all(self) -> None:
        if not self._sites:
            QMessageBox.information(self, tr("no_sites_title"), tr("no_sites_body"))
            return
        self._start_backup_batch(list(self._sites))

    def _on_retry_failed(self) -> None:
        targets = [s for s in self._sites if s.domain in self._failed_domains]
        if not targets:
            QMessageBox.information(self, tr("no_failed_title"), tr("no_failed_body"))
            return
        self._start_backup_batch(targets)

    def _start_backup_batch(self, targets: list[SiteInfo]) -> None:
        srv = self.current_server()
        if not srv:
            QMessageBox.warning(self, tr("no_active_server_title"), tr("no_active_server_body"))
            return

        scope = self.current_scope()
        if not scope.is_valid():
            QMessageBox.warning(self, tr("no_scope_title"), tr("no_scope_body"))
            return

        is_full = scope.mode == BackupMode.FULL_ACCOUNT
        if self._current_privs and self._current_privs.missing_required_acls and (is_full or not srv.ssh_enabled):
            missing = "\n• ".join(self._current_privs.missing_required_acls)
            QMessageBox.critical(
                self,
                tr("insufficient_privs_title"),
                tr("insufficient_privs_body", missing=missing),
            )
            return

        try:
            token, ssh_secret = self._load_server_secrets(srv)
        except Exception as exc:
            QMessageBox.warning(self, tr("cred_error_title"), str(exc))
            return

        target_dir = Path(self.target_dir_edit.text().strip() or str(get_default_backup_dir()))
        concurrency = 1 if is_full else self.concurrency_spin.value()
        site_delay = self.site_delay_spin.value()

        if is_full:
            confirm = QMessageBox.warning(
                self,
                tr("confirm_full_backup_title"),
                tr(
                    "confirm_full_backup_body",
                    name=srv.name,
                    host=srv.host,
                    count=len(targets),
                    delay=site_delay,
                    target_dir=target_dir,
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
        else:
            confirm = QMessageBox.question(
                self,
                tr("confirm_backup_title"),
                tr(
                    "confirm_backup_body",
                    name=srv.name,
                    host=srv.host,
                    count=len(targets),
                    scope=translate_scope(scope),
                    concurrency=concurrency,
                    delay=site_delay,
                    target_dir=target_dir,
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
        if confirm != QMessageBox.StandardButton.Yes:
            return

        self._is_backing_up = True
        for s in targets:
            s.status = BackupStatus.QUEUED
            s.progress = 0
            s.status_detail = translate_status(BackupStatus.QUEUED)
            self._failed_domains.discard(s.domain)

        self.overall_progress.setValue(0)
        self.overall_detail_lbl.setText(tr("progress_summary", completed=0, failed=0, total=len(targets)))
        self.kpi_completed.setText("0")
        self.kpi_failed.setText("0")
        self.kpi_downloaded.setText("0 B")
        self.kpi_speed.setText("0 B/s")
        self.kpi_eta.setText("--:--")
        self._render_site_table()
        self._update_button_states()

        self._backup_worker = BackupRunWorker(
            server=srv,
            api_token=token,
            ssh_secret=ssh_secret,
            db=self.db,
            sites=targets,
            target_dir=target_dir,
            scope=scope,
            concurrency=concurrency,
            site_delay_seconds=site_delay,
            parent=self,
        )
        self._backup_worker.progress_updated.connect(self._on_backup_progress)
        self._backup_worker.site_completed.connect(self._on_site_backup_completed)
        self._backup_worker.batch_finished.connect(self._on_backup_batch_finished)
        self._backup_worker.fatal_error.connect(self._on_backup_fatal_error)
        self._backup_worker.start()

    def _on_stop_backup(self) -> None:
        if self._backup_worker and self._backup_worker.isRunning():
            self.stop_btn.setEnabled(False)
            self.overall_detail_lbl.setText(tr("stopping_cleanup"))
            self._backup_worker.request_stop()

    def _on_backup_progress(self, event: BackupProgressEvent) -> None:
        site = self._sites_by_domain.get(event.domain)
        if site:
            site.status = event.status
            site.progress = event.site_progress
            site.status_detail = event.detail

        row_idx = self._row_by_domain.get(event.domain)
        if row_idx is not None:
            status_item = self.site_table.item(row_idx, self.COL_STATUS)
            if status_item:
                self._style_status_item(status_item, event.status, event.detail)
            pbar = self._progress_bars.get(event.domain)
            if pbar:
                pbar.setValue(event.site_progress)
                self._style_progress_bar(pbar, event.status)

        self.overall_progress.setValue(event.overall_progress)
        self.kpi_completed.setText(str(event.completed_count))
        self.kpi_failed.setText(str(event.failed_count))
        self.kpi_downloaded.setText(format_bytes(event.total_downloaded_bytes))
        self.kpi_speed.setText(format_speed(event.speed_bps))
        self.kpi_eta.setText(format_duration(event.eta_seconds))
        self.overall_detail_lbl.setText(
            tr(
                "progress_summary",
                completed=event.completed_count,
                failed=event.failed_count,
                total=event.total_count,
            )
        )

    def _on_site_backup_completed(self, result: SiteBackupResult) -> None:
        site = self._sites_by_domain.get(result.site.domain)
        if site:
            site.status = result.status
            site.status_detail = result.error_message or translate_status(result.status)
            if result.databases:
                site.databases = list(result.databases)
                site.database_count = len(result.databases)
            if result.status == BackupStatus.COMPLETED:
                site.progress = 100
                site.last_backup_at = result.finished_at
                self._failed_domains.discard(site.domain)
            elif result.status == BackupStatus.FAILED:
                self._failed_domains.add(site.domain)

        row_idx = self._row_by_domain.get(result.site.domain)
        if row_idx is not None:
            if result.status == BackupStatus.COMPLETED:
                last_item = self.site_table.item(row_idx, self.COL_LAST)
                if last_item:
                    last_item.setText(result.finished_at)
            db_item = self.site_table.item(row_idx, self.COL_DBS)
            if db_item and result.site.database_count >= 0:
                db_item.setText(str(result.site.database_count))
                if result.site.databases:
                    db_item.setToolTip(tr("dbs_tooltip", dbs="\n".join(result.site.databases)))

    def _on_backup_batch_finished(self, results: list[SiteBackupResult]) -> None:
        self._is_backing_up = False
        completed = sum(1 for r in results if r.status == BackupStatus.COMPLETED)
        failed = sum(1 for r in results if r.status == BackupStatus.FAILED)
        cancelled = sum(1 for r in results if r.status == BackupStatus.CANCELLED)
        total_bytes = sum(r.total_bytes for r in results)

        self.kpi_completed.setText(str(completed))
        self.kpi_failed.setText(str(failed))
        self.kpi_downloaded.setText(format_bytes(total_bytes))
        self.kpi_speed.setText("0 B/s")
        self.kpi_eta.setText("00:00" if failed == 0 and cancelled == 0 else "--:--")
        if failed == 0 and cancelled == 0 and results:
            self.overall_progress.setValue(100)

        summary = tr("batch_summary", completed=completed, failed=failed)
        if cancelled:
            summary += tr("batch_summary_cancelled", cancelled=cancelled)
        self.overall_detail_lbl.setText(summary)
        self.statusBar().showMessage(summary)
        self._update_button_states()

    def _on_backup_fatal_error(self, err: str) -> None:
        self._is_backing_up = False
        logger.error("Critical backup engine error: %s", err)
        title = tr("backup_error_title")
        QTimer.singleShot(0, lambda e=err, ti=title: QMessageBox.critical(self, ti, e))
        self._update_button_states()

    # ------------------------------------------------------------------
    # Helpers & Lifecycle
    # ------------------------------------------------------------------
    def _update_kpis(self) -> None:
        self.kpi_total.setText(str(len(self._sites)))
        self.kpi_selected.setText(str(len(self._selected_domains)))

    def _update_button_states(self) -> None:
        has_server = self.current_server() is not None
        has_sites = len(self._sites) > 0
        has_selected = len(self._selected_domains) > 0
        has_failed = len(self._failed_domains) > 0
        scope_ok = self.current_scope().is_valid()
        is_full = self.current_backup_mode() == BackupMode.FULL_ACCOUNT
        busy = self._is_backing_up

        self.server_combo.setEnabled(not busy)
        self.add_server_btn.setEnabled(not busy)
        self.edit_server_btn.setEnabled(has_server and not busy)
        self.delete_server_btn.setEnabled(has_server and not busy)
        self.test_conn_btn.setEnabled(has_server and not busy)
        self.lang_combo.setEnabled(not busy)
        self.browse_dir_btn.setEnabled(not busy)
        self.backup_mode_combo.setEnabled(not busy)
        self.scope_public_html_chk.setEnabled(not busy and not is_full)
        self.scope_sql_chk.setEnabled(not busy and not is_full)
        self.scope_compress_sql_chk.setEnabled(self.scope_sql_chk.isChecked() and not busy and not is_full)
        self.concurrency_spin.setEnabled(not busy and not is_full)
        self.site_delay_spin.setEnabled(not busy)

        self.refresh_sites_btn.setEnabled(has_server and not busy)
        self.select_all_btn.setEnabled(has_sites and not busy)
        self.backup_selected_btn.setEnabled(has_server and has_selected and scope_ok and not busy)
        self.backup_all_btn.setEnabled(has_server and has_sites and scope_ok and not busy)
        self.retry_failed_btn.setEnabled(has_server and has_failed and scope_ok and not busy)
        self.stop_btn.setEnabled(busy)

    @staticmethod
    def _log_level_colors(level: str) -> tuple[str, str]:
        lvl = (level or "INFO").strip().upper()
        if lvl in ("ERROR", "CRITICAL"):
            return "#F85149", "#FFA198"
        if lvl in ("WARNING", "WARN"):
            return "#D29922", "#E3B341"
        if lvl == "DEBUG":
            return "#6E7681", "#8B949E"
        return "#58A6FF", "#C9D1D9"

    def _append_log_line(self, ts: str, level: str, message: str) -> None:
        scrollbar = self.log_view.verticalScrollBar()
        stick_to_bottom = scrollbar.value() >= scrollbar.maximum() - 4

        cursor = self.log_view.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        if not self.log_view.document().isEmpty():
            cursor.insertBlock()

        ts_fmt = QTextCharFormat()
        ts_fmt.setForeground(QColor("#7D8590"))
        cursor.insertText(f"[{ts}] ", ts_fmt)

        level_color, msg_color = self._log_level_colors(level)
        lvl_fmt = QTextCharFormat()
        lvl_fmt.setForeground(QColor(level_color))
        cursor.insertText(f"[{level:<7}] ", lvl_fmt)

        msg_fmt = QTextCharFormat()
        msg_fmt.setForeground(QColor(msg_color))
        cursor.insertText(message, msg_fmt)

        if stick_to_bottom:
            scrollbar.setValue(scrollbar.maximum())

    def closeEvent(self, event) -> None:
        if self._backup_worker and self._backup_worker.isRunning():
            ans = QMessageBox.question(
                self,
                tr("close_running_title"),
                tr("close_running_body"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self._backup_worker.request_stop()
            self._backup_worker.wait(5000)

        if self._test_worker is not None:
            self._test_worker.detach()
        if self._fetch_worker is not None:
            self._fetch_worker.request_cancel()
            self._fetch_worker.detach()

        logging.getLogger("whm_backup").removeHandler(self._log_handler)
        self.db.close()
        event.accept()
