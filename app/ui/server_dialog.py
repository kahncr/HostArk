"""Dialog to add, edit, and test WHM server profiles (API token + optional SSH)."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTextEdit,
    QVBoxLayout,
)

from app.api.ssh_client import fetch_server_host_key, save_trusted_host_key
from app.config import DEFAULT_CPANEL_PORT, DEFAULT_SSH_PORT, DEFAULT_WHM_PORT, UNKNOWN_WHM_VERSION
from app.engine.workers import ServerTestWorker
from app.i18n import tr
from app.models import PrivilegeInfo, ServerConfig, TransportMode
from app.security.validators import (
    normalize_and_validate_host,
    validate_port,
    validate_whm_username,
)
from app.ui.theme import get_monospace_font


class ServerDialog(QDialog):
    """Modal dialog for adding/editing a WHM server and testing its privileges."""

    def __init__(
        self,
        server: ServerConfig | None = None,
        existing_token: str = "",
        existing_ssh_secret: str = "",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("srv_dlg_title_edit") if server else tr("srv_dlg_title_add"))
        self.setMinimumWidth(640)
        self._original = server
        self._existing_token = existing_token
        self._existing_ssh_secret = existing_ssh_secret
        self._test_worker: ServerTestWorker | None = None
        self._last_privs: PrivilegeInfo | None = None

        self._build_ui()
        if server:
            self._populate(server)

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(10)

        # WHM Connection group
        whm_group = QGroupBox(tr("srv_whm_group"))
        whm_form = QFormLayout(whm_group)
        whm_form.setLabelAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        whm_form.setHorizontalSpacing(10)
        whm_form.setVerticalSpacing(7)

        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText(tr("srv_name_ph"))

        self.host_edit = QLineEdit()
        self.host_edit.setPlaceholderText(tr("srv_host_ph"))

        ports_row = QHBoxLayout()
        ports_row.setSpacing(8)
        self.whm_port_spin = QSpinBox()
        self.whm_port_spin.setRange(1, 65535)
        self.whm_port_spin.setValue(DEFAULT_WHM_PORT)
        self.whm_port_spin.setMinimumWidth(84)
        self.cpanel_port_spin = QSpinBox()
        self.cpanel_port_spin.setRange(1, 65535)
        self.cpanel_port_spin.setValue(DEFAULT_CPANEL_PORT)
        self.cpanel_port_spin.setMinimumWidth(84)
        ports_row.addWidget(QLabel("WHM:"))
        ports_row.addWidget(self.whm_port_spin)
        ports_row.addSpacing(12)
        ports_row.addWidget(QLabel("cPanel:"))
        ports_row.addWidget(self.cpanel_port_spin)
        ports_row.addStretch()

        self.user_edit = QLineEdit()
        self.user_edit.setPlaceholderText(tr("srv_user_ph"))
        self.user_edit.setText("root")

        self.token_edit = QLineEdit()
        self.token_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.token_edit.setPlaceholderText(
            tr("srv_token_ph_edit") if self._original else tr("srv_token_ph_new")
        )

        self.transport_combo = QComboBox()
        self.transport_combo.addItem(tr("srv_transport_api"), TransportMode.API.value)
        self.transport_combo.addItem(tr("srv_transport_auto"), TransportMode.AUTO.value)
        self.transport_combo.addItem(tr("srv_transport_ssh"), TransportMode.SSH.value)

        ca_row = QHBoxLayout()
        ca_row.setSpacing(6)
        self.ca_bundle_edit = QLineEdit()
        self.ca_bundle_edit.setPlaceholderText(tr("srv_ca_ph"))
        ca_browse_btn = QPushButton(tr("srv_browse"))
        ca_browse_btn.clicked.connect(self._browse_ca_bundle)
        ca_row.addWidget(self.ca_bundle_edit, 1)
        ca_row.addWidget(ca_browse_btn)

        whm_form.addRow(tr("srv_name"), self.name_edit)
        whm_form.addRow(tr("srv_host"), self.host_edit)
        whm_form.addRow(tr("srv_ports"), ports_row)
        whm_form.addRow(tr("srv_user"), self.user_edit)
        whm_form.addRow(tr("srv_token"), self.token_edit)
        whm_form.addRow(tr("srv_transport"), self.transport_combo)
        whm_form.addRow(tr("srv_ca"), ca_row)
        root.addWidget(whm_group)

        # Optional Authorized SSH Group
        ssh_group = QGroupBox(tr("srv_ssh_group"))
        ssh_layout = QVBoxLayout(ssh_group)
        ssh_layout.setSpacing(8)

        self.ssh_enabled_chk = QCheckBox(tr("srv_ssh_enable"))
        self.ssh_enabled_chk.toggled.connect(self._toggle_ssh_fields)
        ssh_layout.addWidget(self.ssh_enabled_chk)

        ssh_form = QFormLayout()
        ssh_form.setLabelAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        ssh_form.setHorizontalSpacing(10)
        ssh_form.setVerticalSpacing(7)

        self.ssh_host_edit = QLineEdit()
        self.ssh_host_edit.setPlaceholderText(tr("srv_ssh_host_ph"))

        self.ssh_port_spin = QSpinBox()
        self.ssh_port_spin.setRange(1, 65535)
        self.ssh_port_spin.setValue(DEFAULT_SSH_PORT)
        self.ssh_port_spin.setMinimumWidth(84)

        self.ssh_user_edit = QLineEdit()
        self.ssh_user_edit.setPlaceholderText(tr("srv_ssh_user_ph"))

        key_row = QHBoxLayout()
        key_row.setSpacing(6)
        self.ssh_key_edit = QLineEdit()
        self.ssh_key_edit.setPlaceholderText(tr("srv_ssh_key_ph"))
        self.ssh_key_btn = QPushButton(tr("srv_browse"))
        self.ssh_key_btn.clicked.connect(self._browse_ssh_key)
        key_row.addWidget(self.ssh_key_edit, 1)
        key_row.addWidget(self.ssh_key_btn)

        self.ssh_use_password_chk = QCheckBox(tr("srv_ssh_use_pass"))
        self.ssh_secret_edit = QLineEdit()
        self.ssh_secret_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.ssh_secret_edit.setPlaceholderText(tr("srv_ssh_secret_ph"))

        self.trust_host_key_btn = QPushButton(tr("srv_ssh_hostkey_btn"))
        self.trust_host_key_btn.clicked.connect(self._verify_and_trust_ssh_host_key)

        ssh_form.addRow(tr("srv_ssh_host"), self.ssh_host_edit)
        ssh_form.addRow(tr("srv_ssh_port"), self.ssh_port_spin)
        ssh_form.addRow(tr("srv_ssh_user"), self.ssh_user_edit)
        ssh_form.addRow(tr("srv_ssh_key"), key_row)
        ssh_form.addRow("", self.ssh_use_password_chk)
        ssh_form.addRow(tr("srv_ssh_secret"), self.ssh_secret_edit)
        ssh_form.addRow(tr("srv_ssh_hostkey_lbl"), self.trust_host_key_btn)
        ssh_layout.addLayout(ssh_form)
        root.addWidget(ssh_group)

        # Connection test output panel
        self.test_output = QTextEdit()
        self.test_output.setObjectName("monoOutput")
        self.test_output.setFont(get_monospace_font(12))
        self.test_output.setReadOnly(True)
        self.test_output.setMaximumHeight(115)
        self.test_output.setPlaceholderText(tr("srv_test_ph"))
        root.addWidget(self.test_output)

        # Bottom buttons
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.test_btn = QPushButton(tr("test_connection"))
        self.test_btn.clicked.connect(self._run_connection_test)
        btn_row.addWidget(self.test_btn)
        btn_row.addStretch()

        cancel_btn = QPushButton(tr("srv_cancel"))
        cancel_btn.clicked.connect(self.reject)
        self.save_btn = QPushButton(tr("srv_save"))
        self.save_btn.setObjectName("primaryBtn")
        self.save_btn.clicked.connect(self._on_save)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(self.save_btn)
        root.addLayout(btn_row)

        self._toggle_ssh_fields(False)

    def _populate(self, s: ServerConfig) -> None:
        self.name_edit.setText(s.name)
        self.host_edit.setText(s.host)
        self.whm_port_spin.setValue(s.whm_port)
        self.cpanel_port_spin.setValue(s.cpanel_port)
        self.user_edit.setText(s.username)
        idx = self.transport_combo.findData(s.transport_mode.value)
        if idx >= 0:
            self.transport_combo.setCurrentIndex(idx)
        self.ca_bundle_edit.setText(s.ca_bundle_path)
        self.ssh_enabled_chk.setChecked(s.ssh_enabled)
        self.ssh_host_edit.setText(s.ssh_host)
        self.ssh_port_spin.setValue(s.ssh_port)
        self.ssh_user_edit.setText(s.ssh_username)
        self.ssh_key_edit.setText(s.ssh_key_path)
        self.ssh_use_password_chk.setChecked(s.ssh_use_password)
        self._toggle_ssh_fields(s.ssh_enabled)

    def _toggle_ssh_fields(self, enabled: bool) -> None:
        for widget in (
            self.ssh_host_edit,
            self.ssh_port_spin,
            self.ssh_user_edit,
            self.ssh_key_edit,
            self.ssh_key_btn,
            self.ssh_use_password_chk,
            self.ssh_secret_edit,
            self.trust_host_key_btn,
        ):
            widget.setEnabled(enabled)

    def _browse_ca_bundle(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, tr("srv_ca"), "", "PEM/CRT (*.pem *.crt *.cer);;All (*)")
        if path:
            self.ca_bundle_edit.setText(path)

    def _browse_ssh_key(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, tr("srv_ssh_key"), "", "All Files (*)")
        if path:
            self.ssh_key_edit.setText(path)

    def _verify_and_trust_ssh_host_key(self) -> None:
        try:
            host = normalize_and_validate_host(self.ssh_host_edit.text() or self.host_edit.text())
            port = validate_port(self.ssh_port_spin.value(), "SSH Port")
            key, fp = fetch_server_host_key(host, port)
        except Exception as exc:
            QMessageBox.warning(self, tr("srv_ssh_fp_fail"), str(exc))
            return

        answer = QMessageBox.question(
            self,
            tr("srv_ssh_fp_title"),
            tr("srv_ssh_fp_body", host=host, port=port, fp=fp),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer == QMessageBox.StandardButton.Yes:
            save_trusted_host_key(host, port, key)
            self.test_output.append(f"[SSH] Host key trusted: {fp}")

    def _collect_validated(self) -> tuple[ServerConfig, str, str]:
        name = self.name_edit.text().strip()
        if not name:
            raise ValueError("Sunucu adı boş olamaz." if tr("srv_save") == "Kaydet" else "Server name cannot be empty.")
        host = normalize_and_validate_host(self.host_edit.text())
        whm_port = validate_port(self.whm_port_spin.value(), "WHM Port")
        cpanel_port = validate_port(self.cpanel_port_spin.value(), "cPanel Port")
        username = validate_whm_username(self.user_edit.text())

        token = self.token_edit.text().strip() or self._existing_token
        if not token:
            raise ValueError("WHM API token girilmelidir." if tr("srv_save") == "Kaydet" else "WHM API token is required.")

        ssh_enabled = self.ssh_enabled_chk.isChecked()
        ssh_host = ""
        ssh_user = ""
        if ssh_enabled:
            raw_ssh_host = self.ssh_host_edit.text().strip()
            if raw_ssh_host:
                ssh_host = normalize_and_validate_host(raw_ssh_host)
            raw_ssh_user = self.ssh_user_edit.text().strip()
            if raw_ssh_user:
                ssh_user = validate_whm_username(raw_ssh_user)

        ssh_secret = self.ssh_secret_edit.text().strip() or self._existing_ssh_secret
        mode = TransportMode(self.transport_combo.currentData())

        cfg = ServerConfig(
            id=self._original.id if self._original else None,
            name=name,
            host=host,
            whm_port=whm_port,
            cpanel_port=cpanel_port,
            username=username,
            transport_mode=mode,
            ca_bundle_path=self.ca_bundle_edit.text().strip(),
            ssh_enabled=ssh_enabled,
            ssh_host=ssh_host,
            ssh_port=self.ssh_port_spin.value(),
            ssh_username=ssh_user,
            ssh_key_path=self.ssh_key_edit.text().strip(),
            ssh_use_password=self.ssh_use_password_chk.isChecked(),
            detected_role=self._last_privs.role_label if self._last_privs else (self._original.detected_role if self._original else ""),
            whm_version=self._last_privs.whm_version if self._last_privs else (self._original.whm_version if self._original else ""),
        )
        return cfg, token, ssh_secret

    def _run_connection_test(self) -> None:
        try:
            cfg, token, ssh_secret = self._collect_validated()
        except Exception as exc:
            QMessageBox.warning(self, tr("srv_validation_err"), str(exc))
            return

        self.test_btn.setEnabled(False)
        self.save_btn.setEnabled(False)
        self.test_output.clear()
        self.test_output.setPlainText(tr("srv_testing_msg"))

        if self._test_worker is not None:
            self._test_worker.detach()
        self._test_worker = ServerTestWorker(cfg, token, ssh_secret, parent=self)
        self._test_worker.succeeded.connect(self._on_test_ok)
        self._test_worker.failed.connect(self._on_test_fail)
        self._test_worker.finished.connect(self._on_test_done)
        self._test_worker.start()

    def _on_test_ok(self, privs: PrivilegeInfo, ssh_summary: str) -> None:
        self._last_privs = privs
        active_count = sum(1 for v in privs.privileges.values() if v)
        lines = [
            tr("srv_test_ok_header"),
            tr("srv_test_ok_server", hostname=privs.hostname, version=privs.whm_version or UNKNOWN_WHM_VERSION),
            tr("srv_test_ok_role", role=privs.role_label, username=privs.username, acl_count=active_count),
        ]
        if privs.missing_required_acls:
            lines.append(tr("srv_test_missing_hdr"))
            for acl in privs.missing_required_acls:
                lines.append(f"  - {acl}")
            lines.append(tr("srv_test_missing_note"))
        else:
            lines.append(tr("srv_test_all_ok"))
        for warn in privs.warnings:
            lines.append(tr("srv_test_warn", warn=warn))
        if ssh_summary:
            lines.append(ssh_summary)
        self.test_output.setPlainText("\n".join(lines))

    def _on_test_fail(self, error_text: str) -> None:
        self.test_output.setPlainText(tr("srv_test_fail_header", err=error_text))

    def _on_test_done(self) -> None:
        self.test_btn.setEnabled(True)
        self.save_btn.setEnabled(True)

    def _on_save(self) -> None:
        try:
            self._result = self._collect_validated()
        except Exception as exc:
            QMessageBox.warning(self, tr("srv_missing_info"), str(exc))
            return
        if self._test_worker is not None:
            self._test_worker.detach()
        self.accept()

    def reject(self) -> None:
        if self._test_worker is not None:
            self._test_worker.detach()
        super().reject()

    def get_result(self) -> tuple[ServerConfig, str, str]:
        return self._result
