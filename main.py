"""Application entry point for HostArk."""

from __future__ import annotations

import faulthandler
import sys
import threading
import traceback
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication, QMessageBox

from app.config import APP_NAME, APP_VERSION, get_app_data_dir, harden_file_permissions
from app.security.logging_utils import configure_logging, redact_secrets
from app.ui.main_window import MainWindow
from app.ui.theme import apply_app_theme


def _install_crash_diagnostics() -> object | None:
    """Enable faulthandler and redacted crash logging to `crash.log`."""
    crash_log_path = get_app_data_dir() / "crash.log"
    fh = None
    try:
        fh = crash_log_path.open("a", encoding="utf-8")
        harden_file_permissions(crash_log_path)
        faulthandler.enable(file=fh, all_threads=True)
    except Exception:
        fh = None

    def _write_crash(prefix: str, exc_type, exc_value, exc_tb) -> str:
        tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        redacted = redact_secrets(tb_text)
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            with crash_log_path.open("a", encoding="utf-8") as log_fh:
                log_fh.write(f"\n=== [{stamp}] {prefix} ===\n{redacted}\n")
            harden_file_permissions(crash_log_path)
        except Exception:
            pass
        sys.stderr.write(f"{prefix}:\n{redacted}\n")
        return redacted

    def _sys_hook(exc_type, exc_value, exc_tb) -> None:
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        redacted = _write_crash("UNHANDLED EXCEPTION", exc_type, exc_value, exc_tb)
        app = QApplication.instance()
        if app is not None:
            try:
                QMessageBox.critical(
                    None,
                    "Beklenmeyen Uygulama Hatası",
                    f"Beklenmeyen bir hata oluştu (detaylar {crash_log_path} dosyasına yazıldı):\n\n"
                    f"{redacted[-700:]}",
                )
            except Exception:
                pass

    def _thread_hook(args: threading.ExceptHookArgs) -> None:
        _write_crash(f"THREAD EXCEPTION ({args.thread.name if args.thread else 'unknown'})", args.exc_type, args.exc_value, args.exc_traceback)

    sys.excepthook = _sys_hook
    threading.excepthook = _thread_hook
    return fh


def main() -> int:
    configure_logging()
    crash_fh = _install_crash_diagnostics()
    try:
        QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
            Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
        )
        app = QApplication(sys.argv)
        app.setApplicationName(APP_NAME)
        app.setApplicationVersion(APP_VERSION)
        apply_app_theme(app)

        window = MainWindow()
        window.show()
        return app.exec()
    finally:
        if crash_fh is not None:
            try:
                faulthandler.disable()
                crash_fh.close()
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
