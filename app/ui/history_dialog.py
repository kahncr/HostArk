"""SQLite-backed backup history viewer dialog (TR/EN localized)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from app.config import UNKNOWN_WHM_VERSION
from app.i18n import tr, translate_status
from app.models import BackupStatus
from app.security.validators import format_bytes, format_duration
from app.storage.database import DatabaseRepository


class HistoryDialog(QDialog):
    """Displays persisted SQLite backup history with search and folder navigation."""

    def __init__(self, db: DatabaseRepository, server_id: int | None = None, parent=None) -> None:
        super().__init__(parent)
        self.db = db
        self.server_id = server_id
        self.setWindowTitle(tr("hist_title"))
        self.resize(1120, 560)
        self._build_ui()
        self._load_history()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        top = QHBoxLayout()
        top.setSpacing(8)
        self.search_edit = QLineEdit()
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setPlaceholderText(tr("hist_search_ph"))
        self.search_edit.textChanged.connect(self._load_history)
        refresh_btn = QPushButton(tr("hist_refresh"))
        refresh_btn.clicked.connect(self._load_history)
        self.open_folder_btn = QPushButton(tr("hist_open_folder"))
        self.open_folder_btn.clicked.connect(self._open_selected_folder)
        search_lbl = QLabel(tr("hist_search"))
        search_lbl.setObjectName("sectionTitle")
        top.addWidget(search_lbl)
        top.addWidget(self.search_edit, 1)
        top.addWidget(refresh_btn)
        top.addWidget(self.open_folder_btn)
        layout.addLayout(top)

        self.table = QTableWidget(0, 10)
        self.table.setHorizontalHeaderLabels(
            [
                tr("hist_col_date"),
                tr("hist_col_server"),
                tr("hist_col_whm_version"),
                tr("hist_col_domain"),
                tr("hist_col_user"),
                tr("hist_col_scope"),
                tr("hist_col_status"),
                tr("hist_col_size"),
                tr("hist_col_db"),
                tr("hist_col_detail"),
            ]
        )
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(30)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(7, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(8, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(9, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table, 1)

        bottom = QHBoxLayout()
        bottom.setSpacing(8)
        self.count_label = QLabel("")
        self.count_label.setObjectName("mutedLabel")
        close_btn = QPushButton(tr("hist_close"))
        close_btn.clicked.connect(self.accept)
        bottom.addWidget(self.count_label)
        bottom.addStretch()
        bottom.addWidget(close_btn)
        layout.addLayout(bottom)

    def _load_history(self) -> None:
        records = self.db.list_history(limit=300, server_id=None, search=self.search_edit.text())
        self.table.setRowCount(len(records))
        for row_idx, rec in enumerate(records):
            date_item = QTableWidgetItem(rec.finished_at or rec.started_at)
            date_item.setData(Qt.ItemDataRole.UserRole, rec.backup_path)
            self.table.setItem(row_idx, 0, date_item)
            self.table.setItem(row_idx, 1, QTableWidgetItem(rec.server_name))

            ver_text = rec.whm_version or UNKNOWN_WHM_VERSION
            ver_item = QTableWidgetItem(ver_text)
            ver_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if ver_text == UNKNOWN_WHM_VERSION:
                ver_item.setForeground(QColor("#8B949E"))
            self.table.setItem(row_idx, 2, ver_item)

            self.table.setItem(row_idx, 3, QTableWidgetItem(rec.domain))
            self.table.setItem(row_idx, 4, QTableWidgetItem(rec.username))
            self.table.setItem(row_idx, 5, QTableWidgetItem(rec.scope))

            status_item = QTableWidgetItem(translate_status(rec.status))
            if rec.status == BackupStatus.COMPLETED.value:
                status_item.setForeground(QColor("#3FB950"))
            elif rec.status == BackupStatus.FAILED.value:
                status_item.setForeground(QColor("#F85149"))
            else:
                status_item.setForeground(QColor("#D29922"))
            self.table.setItem(row_idx, 6, status_item)

            size_item = QTableWidgetItem(format_bytes(rec.bytes_downloaded))
            size_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.table.setItem(row_idx, 7, size_item)

            db_item = QTableWidgetItem(str(rec.database_count))
            db_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.table.setItem(row_idx, 8, db_item)

            detail = format_duration(rec.duration_seconds)
            if rec.error_message:
                detail = f"{detail} | {rec.error_message}"
            detail_item = QTableWidgetItem(detail)
            detail_item.setToolTip(rec.error_message or rec.backup_path)
            self.table.setItem(row_idx, 9, detail_item)

        self.count_label.setText(tr("hist_count", count=len(records)))

    def _open_selected_folder(self) -> None:
        row = self.table.currentRow()
        if row < 0:
            return
        item = self.table.item(row, 0)
        path_str = item.data(Qt.ItemDataRole.UserRole) if item else ""
        if not path_str or not Path(path_str).exists():
            QMessageBox.information(self, tr("hist_folder_missing_title"), tr("hist_folder_missing_body"))
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(path_str))
