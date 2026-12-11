"""Thread-safe background workers bridging Python threads to PySide6 main thread.

Architecture note:
Instead of subclassing `QThread` and emitting `Signal(object)` across OS threads
(which can trigger Shiboken6 refcount / access-violation crashes on Windows),
each worker runs in a standard Python `threading.Thread`, places results into a
thread-safe `queue.Queue`, and wakes the Qt main thread with a zero-argument
`QueuedConnection` signal (`_wake`). All payload signals are then emitted strictly
on the Qt GUI thread.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from PySide6.QtCore import QObject, Qt, Signal

from app.api.ssh_client import SSHBackupClient
from app.api.whm_client import WHMClient
from app.config import DB_QUERY_CONCURRENCY, DB_QUERY_PACE_SECONDS
from app.engine.backup_engine import BackupEngine
from app.models import (
    BackupProgressEvent,
    BackupScope,
    PrivilegeInfo,
    ServerConfig,
    SiteBackupResult,
    SiteInfo,
)
from app.security.logging_utils import redact_secrets
from app.storage.database import DatabaseRepository

logger = logging.getLogger("whm_backup.workers")


class _QueuedWorkerBase(QObject):
    """Base background worker using `threading.Thread` + `queue.Queue` + zero-arg wake signal."""

    _wake = Signal()
    finished = Signal()

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._queue: queue.Queue[tuple[str, tuple[Any, ...]]] = queue.Queue()
        self._thread: threading.Thread | None = None
        self._running = False
        self._detached = False
        self._wake.connect(self._drain_queue, Qt.ConnectionType.QueuedConnection)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._thread_entry,
            name=f"whm-{self.__class__.__name__}",
            daemon=True,
        )
        self._thread.start()

    def isRunning(self) -> bool:  # noqa: N802 (Qt naming compatibility)
        return self._running and (self._thread is not None and self._thread.is_alive())

    def wait(self, msecs: int = 5000) -> bool:
        if self._thread is None:
            return True
        self._thread.join(timeout=max(0.0, msecs / 1000.0))
        return not self._thread.is_alive()

    def detach(self) -> None:
        """Stop delivering further UI callbacks (e.g. if a dialog was closed)."""
        self._detached = True

    def _post(self, event_name: str, *args: Any) -> None:
        self._queue.put((event_name, args))
        if not self._detached:
            try:
                self._wake.emit()
            except RuntimeError:
                # QObject already deleted on GUI shutdown
                pass

    def _thread_entry(self) -> None:
        try:
            self._run_work()
        except Exception as exc:
            self._post("failed", redact_secrets(str(exc)))
        finally:
            self._running = False
            self._post("__finished__")

    def _drain_queue(self) -> None:
        while True:
            try:
                event_name, args = self._queue.get_nowait()
            except queue.Empty:
                break
            if self._detached:
                continue
            if event_name == "__finished__":
                self.finished.emit()
            else:
                self._dispatch_main_thread(event_name, args)

    def _run_work(self) -> None:
        raise NotImplementedError

    def _dispatch_main_thread(self, event_name: str, args: tuple[Any, ...]) -> None:
        raise NotImplementedError


class ServerTestWorker(_QueuedWorkerBase):
    """Tests WHM API authentication, privilege detection, and optional SSH access."""

    succeeded = Signal(object, str)  # (PrivilegeInfo, ssh_summary) - emitted on main thread only
    failed = Signal(str)

    def __init__(
        self,
        server: ServerConfig,
        api_token: str,
        ssh_secret: str | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.server = server
        self.api_token = api_token
        self.ssh_secret = ssh_secret

    def _run_work(self) -> None:
        with WHMClient(self.server, self.api_token, timeout=30.0) as whm:
            privs: PrivilegeInfo = whm.get_privileges()

        ssh_summary = ""
        if self.server.ssh_enabled:
            with SSHBackupClient(self.server, ssh_secret=self.ssh_secret, timeout=20.0) as ssh:
                ssh_out = ssh.test_connection()
                ssh_summary = f"SSH Bağlantısı Başarılı ({ssh_out.replace(chr(10), ' | ')})"

        self._post("succeeded", privs, ssh_summary)

    def _dispatch_main_thread(self, event_name: str, args: tuple[Any, ...]) -> None:
        if event_name == "succeeded":
            self.succeeded.emit(args[0], args[1])
        elif event_name == "failed":
            self.failed.emit(args[0])


class SiteFetchWorker(_QueuedWorkerBase):
    """Fetches accessible cPanel accounts from WHM and gently counts databases."""

    progress_status = Signal(str)
    succeeded = Signal(object, list)  # (PrivilegeInfo, list[SiteInfo]) - emitted on main thread only
    failed = Signal(str)

    def __init__(
        self,
        server: ServerConfig,
        api_token: str,
        db: DatabaseRepository,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.server = server
        self.api_token = api_token
        self.db = db
        self._cancel = threading.Event()

    def request_cancel(self) -> None:
        self._cancel.set()

    def _run_work(self) -> None:
        self._post("progress_status", "WHM yetkileri kontrol ediliyor...")
        with WHMClient(self.server, self.api_token, timeout=45.0) as whm:
            privs = whm.get_privileges()
            if not privs.can_list_accounts:
                raise PermissionError(
                    "Bu WHM hesabında 'list-accts' yetkisi bulunmuyor. "
                    "cPanel hesaplarını listelemek için WHM API tokenına 'list-accts' yetkisi verilmelidir."
                )

            self._post("progress_status", "Erişilebilir cPanel hesapları alınıyor...")
            sites = whm.list_accounts()
            last_map = self.db.get_last_successful_backups(self.server.id)
            for s in sites:
                s.last_backup_at = last_map.get(s.domain, "")

            if sites and (privs.can_run_cpanel_api or privs.can_query_mysql_info):
                self._post("progress_status", f"{len(sites)} site için veritabanı sayıları sorgulanıyor...")
                self._populate_database_counts(whm, sites)
            elif sites:
                for s in sites:
                    s.database_query_error = "cpanel-api / mysql-info yetkisi yok"

        if self.server.id is not None:
            self.db.update_server_test_info(self.server.id, privs.role_label, privs.whm_version)

        self._post("succeeded", privs, sites)

    def _populate_database_counts(self, whm: WHMClient, sites: list[SiteInfo]) -> None:
        pace_lock = threading.Lock()
        next_allowed = 0.0

        def _query_one(site: SiteInfo) -> tuple[SiteInfo, list[str], str]:
            nonlocal next_allowed
            if self._cancel.is_set():
                return site, [], ""
            with pace_lock:
                now = time.monotonic()
                wait_for = max(0.0, next_allowed - now)
                next_allowed = max(now, next_allowed) + DB_QUERY_PACE_SECONDS
            if wait_for > 0 and self._cancel.wait(wait_for):
                return site, [], ""
            try:
                dbs = whm.list_account_databases(site.username)
                return site, dbs, ""
            except Exception as exc:
                return site, [], redact_secrets(str(exc))

        with ThreadPoolExecutor(max_workers=DB_QUERY_CONCURRENCY, thread_name_prefix="db-count") as pool:
            futs = [pool.submit(_query_one, s) for s in sites]
            for fut in as_completed(futs):
                if self._cancel.is_set():
                    break
                try:
                    target_site, dbs, err_text = fut.result()
                    if err_text:
                        target_site.database_query_error = err_text
                    elif dbs:
                        target_site.databases = dbs
                        target_site.database_count = len(dbs)
                except Exception:
                    pass

    def _dispatch_main_thread(self, event_name: str, args: tuple[Any, ...]) -> None:
        if event_name == "progress_status":
            self.progress_status.emit(args[0])
        elif event_name == "succeeded":
            self.succeeded.emit(args[0], args[1])
        elif event_name == "failed":
            self.failed.emit(args[0])


class BackupRunWorker(_QueuedWorkerBase):
    """Runs BackupEngine.run_batch in a background thread with throttled main-thread UI updates."""

    progress_updated = Signal(object)  # BackupProgressEvent - emitted on main thread only
    site_completed = Signal(object)  # SiteBackupResult - emitted on main thread only
    batch_finished = Signal(list)  # list[SiteBackupResult] - emitted on main thread only
    fatal_error = Signal(str)

    def __init__(
        self,
        server: ServerConfig,
        api_token: str,
        ssh_secret: str | None,
        db: DatabaseRepository,
        sites: list[SiteInfo],
        target_dir: Path,
        scope: BackupScope,
        concurrency: int,
        site_delay_seconds: float = 0.0,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.server = server
        self.api_token = api_token
        self.ssh_secret = ssh_secret
        self.db = db
        self.sites = sites
        self.target_dir = target_dir
        self.scope = scope
        self.concurrency = concurrency
        self.site_delay_seconds = site_delay_seconds
        self.cancel_event = threading.Event()
        self._last_emit_by_domain: dict[str, float] = {}
        self._emit_lock = threading.Lock()

    def request_stop(self) -> None:
        logger.warning("Kullanıcı yedekleme işlemini durdurma talebi gönderdi.")
        self.cancel_event.set()

    def _run_work(self) -> None:
        engine = BackupEngine(
            server=self.server,
            api_token=self.api_token,
            ssh_secret=self.ssh_secret,
            db=self.db,
        )

        def _on_progress(event: BackupProgressEvent) -> None:
            now = time.monotonic()
            force = event.site_progress in (0, 100) or event.status.name in (
                "COMPLETED",
                "FAILED",
                "CANCELLED",
                "VERIFYING",
                "CLEANING",
                "QUEUED",
            )
            with self._emit_lock:
                last = self._last_emit_by_domain.get(event.domain, 0.0)
                if not force and (now - last) < 0.12:
                    return
                self._last_emit_by_domain[event.domain] = now
            self._post("progress_updated", event)

        def _on_site_done(res: SiteBackupResult) -> None:
            self._post("site_completed", res)

        results = engine.run_batch(
            sites=self.sites,
            target_dir=self.target_dir,
            scope=self.scope,
            concurrency=self.concurrency,
            site_delay_seconds=self.site_delay_seconds,
            cancel_event=self.cancel_event,
            progress_cb=_on_progress,
            site_done_cb=_on_site_done,
        )
        self._post("batch_finished", results)

    def _dispatch_main_thread(self, event_name: str, args: tuple[Any, ...]) -> None:
        if event_name == "progress_updated":
            self.progress_updated.emit(args[0])
        elif event_name == "site_completed":
            self.site_completed.emit(args[0])
        elif event_name == "batch_finished":
            self.batch_finished.emit(args[0])
        elif event_name == "failed":
            self.fatal_error.emit(args[0])
