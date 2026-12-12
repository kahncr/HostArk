"""Controlled concurrent WHM/cPanel backup engine with Website & Full Account modes.

Supported backup modes:
1. Website Backup (DEFAULT):
   - `<cpanel_home>/public_html` (all files, subdirectories, hidden files) -> `public_html.zip`
   - Account's MySQL/MariaDB databases exported individually -> `sql/<dbname>.sql` (or optional `.sql.gz`)
   - Never includes emails, DNS, SSL certs, FTP accounts, logs, or files outside `public_html`.
2. Full cPanel Account Backup (OPTIONAL, strictly sequential):
   - Uses official cPanel UAPI `Backup::fullbackup_to_homedir` (Root & Reseller compatible).
   - Verifies permissions, server disk space, user quota, and local disk space before starting.
   - Waits for server-side archive completion, downloads unmodified `.tar.gz`, verifies gzip/tar
     integrity + SHA-256, and removes ONLY the app-created remote archive after verification.

Never modifies or deletes original site files or databases.
"""

from __future__ import annotations

import errno
import gzip
import logging
import shutil
import ssl
import threading
import time
import uuid
import zipfile
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Callable

import httpx

from app.api.cpanel_session import CPanelSessionClient
from app.api.errors import (
    BackupCancelledError,
    IntegrityVerificationError,
    SSHTransportError,
    ValidationError,
    WHMAuthenticationError,
    WHMConnectionError,
    WHMError,
    WHMPermissionError,
    WHMTLSVerificationError,
)
from app.api.ssh_client import SSHBackupClient
from app.api.whm_client import (
    COMPLETED_BACKUP_STATUSES,
    FAILED_BACKUP_STATUSES,
    IN_PROGRESS_BACKUP_STATUSES,
    WHMClient,
)
from app.config import (
    DEFAULT_CONCURRENCY,
    DEFAULT_RETRY_BACKOFF_SECONDS,
    DEFAULT_RETRY_COUNT,
    DEFAULT_SITE_DELAY_SECONDS,
    DOWNLOAD_CHUNK_SIZE,
    FULL_BACKUP_GENERATION_TIMEOUT_SECONDS,
    FULL_BACKUP_MAX_SERVER_PARTITION_PCT,
    FULL_BACKUP_MIN_FREE_BYTES,
    FULL_BACKUP_POLL_INTERVAL_SECONDS,
    FULL_BACKUP_SPACE_SAFETY_MULTIPLIER,
    FULL_BACKUP_STABILITY_SECONDS,
    MAX_CONCURRENCY,
    MAX_SITE_DELAY_SECONDS,
    MIN_CONCURRENCY,
    MIN_SITE_DELAY_SECONDS,
    UNKNOWN_WHM_VERSION,
)
from app.engine.artifacts import write_backup_artifacts
from app.models import (
    BackupMode,
    BackupProgressEvent,
    BackupScope,
    BackupStatus,
    ServerConfig,
    SiteBackupResult,
    SiteInfo,
    TransportMode,
)
from app.security.logging_utils import redact_secrets
from app.security.validators import (
    ensure_within_directory,
    format_bytes,
    normalize_whm_version,
    parse_disk_usage_mb,
    safe_local_filename,
    validate_cpanel_username,
    validate_database_name,
    validate_domain_name,
    validate_full_backup_filename,
    validate_temp_archive_filename,
    verify_gzip_sql_dump,
    verify_sql_dump,
    verify_tar_gz_archive,
    verify_zip_archive,
)
from app.storage.database import DatabaseRepository

logger = logging.getLogger("whm_backup.engine")

_NON_RETRYABLE_OS_ERRNOS = frozenset(
    {
        errno.ENOSPC,
        errno.EROFS,
        errno.EACCES,
        errno.EPERM,
        errno.EDQUOT,
        errno.ENAMETOOLONG,
        errno.EFBIG,
    }
)


class _SpeedTracker:
    """Thread-safe sliding window transfer speed tracker."""

    def __init__(self, window_seconds: float = 5.0) -> None:
        self._window = window_seconds
        self._samples: deque[tuple[float, int]] = deque()
        self._total_bytes = 0
        self._lock = threading.Lock()

    def record(self, byte_count: int) -> tuple[int, float]:
        now = time.monotonic()
        with self._lock:
            self._total_bytes += max(0, byte_count)
            if byte_count > 0:
                self._samples.append((now, byte_count))
            self._prune(now)
            return self._total_bytes, self._compute_bps(now)

    def snapshot(self) -> tuple[int, float]:
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            return self._total_bytes, self._compute_bps(now)

    def _prune(self, now: float) -> None:
        cutoff = now - self._window
        while self._samples and self._samples[0][0] < cutoff:
            self._samples.popleft()

    def _compute_bps(self, now: float) -> float:
        if not self._samples:
            return 0.0
        total = sum(b for _, b in self._samples)
        span = max(0.5, now - self._samples[0][0])
        return total / span


def create_unique_backup_dir(base_backup_dir: Path, domain: str, now: datetime | None = None) -> Path:
    """Atomically create `<base_backup_dir>/<domain>/<YYYY-MM-DD_HH-MM>/` without overwriting existing dirs."""
    safe_domain = validate_domain_name(domain)
    ts = now or datetime.now()
    if base_backup_dir.is_symlink():
        raise ValidationError(f"Hedef yedekleme dizini sembolik bağ olamaz: {base_backup_dir}")
    base_backup_dir.mkdir(parents=True, exist_ok=True)
    raw_domain_dir = base_backup_dir / safe_domain
    if raw_domain_dir.is_symlink():
        raise ValidationError(f"Alan adı yedekleme klasörü sembolik bağ olamaz: {raw_domain_dir}")
    domain_dir = ensure_within_directory(base_backup_dir, raw_domain_dir)
    domain_dir.mkdir(parents=True, exist_ok=True)
    if domain_dir.is_symlink():
        raise ValidationError(f"Alan adı yedekleme klasörü sembolik bağ olamaz: {domain_dir}")

    primary_name = ts.strftime("%Y-%m-%d_%H-%M")
    sec_name = ts.strftime("%Y-%m-%d_%H-%M-%S")

    candidates = [primary_name, sec_name]
    for name in candidates:
        candidate = ensure_within_directory(domain_dir, domain_dir / name)
        try:
            candidate.mkdir(parents=False, exist_ok=False)
            return candidate
        except FileExistsError:
            continue

    counter = 2
    while True:
        candidate = ensure_within_directory(domain_dir, domain_dir / f"{sec_name}_{counter}")
        try:
            candidate.mkdir(parents=False, exist_ok=False)
            return candidate
        except FileExistsError:
            counter += 1


def _is_retryable_error(exc: Exception) -> bool:
    """Only retry transient network/stream issues; never retry auth/ACL/TLS/cancel/validation/disk-full."""
    if isinstance(
        exc,
        (
            BackupCancelledError,
            WHMAuthenticationError,
            WHMPermissionError,
            WHMTLSVerificationError,
            ValidationError,
            ssl.SSLError,
            PermissionError,
            FileExistsError,
            IsADirectoryError,
            NotADirectoryError,
        ),
    ):
        return False
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in _NON_RETRYABLE_OS_ERRNOS:
        return False
    return isinstance(exc, (WHMConnectionError, SSHTransportError, IntegrityVerificationError, OSError))


class BackupEngine:
    """Orchestrates controlled Website and Full Account cPanel backups."""

    def __init__(
        self,
        server: ServerConfig,
        api_token: str,
        ssh_secret: str | None = None,
        db: DatabaseRepository | None = None,
        max_retries: int = DEFAULT_RETRY_COUNT,
        retry_backoff: float = DEFAULT_RETRY_BACKOFF_SECONDS,
        whm_transport: httpx.BaseTransport | None = None,
        cpanel_transport: httpx.BaseTransport | None = None,
        full_backup_poll_interval: float = FULL_BACKUP_POLL_INTERVAL_SECONDS,
        full_backup_stability_seconds: float = FULL_BACKUP_STABILITY_SECONDS,
        full_backup_timeout: float = FULL_BACKUP_GENERATION_TIMEOUT_SECONDS,
    ) -> None:
        self.server = server
        self.api_token = api_token
        self.ssh_secret = ssh_secret
        self.db = db
        self.max_retries = max(1, int(max_retries))
        self.retry_backoff = max(0.2, float(retry_backoff))
        self._whm_transport = whm_transport
        self._cpanel_transport = cpanel_transport
        self.full_backup_poll_interval = max(0.01, float(full_backup_poll_interval))
        self.full_backup_stability_seconds = max(0.0, float(full_backup_stability_seconds))
        self.full_backup_timeout = max(5.0, float(full_backup_timeout))

    def _new_whm_client(self) -> WHMClient:
        return WHMClient(
            server=self.server,
            api_token=self.api_token,
            transport=self._whm_transport,
        )

    def _resolve_transport_mode(self) -> TransportMode:
        if self.server.transport_mode == TransportMode.SSH:
            if not self.server.ssh_enabled:
                raise SSHTransportError(
                    "Sunucu SSH moduna ayarlı ancak SSH bağlantısı etkinleştirilmemiş."
                )
            return TransportMode.SSH
        if self.server.transport_mode == TransportMode.AUTO and self.server.ssh_enabled:
            return TransportMode.AUTO
        return TransportMode.API

    def run_batch(
        self,
        sites: list[SiteInfo],
        target_dir: Path,
        scope: BackupScope,
        concurrency: int = DEFAULT_CONCURRENCY,
        site_delay_seconds: float = DEFAULT_SITE_DELAY_SECONDS,
        cancel_event: threading.Event | None = None,
        progress_cb: Callable[[BackupProgressEvent], None] | None = None,
        site_done_cb: Callable[[SiteBackupResult], None] | None = None,
    ) -> list[SiteBackupResult]:
        """Run controlled backups for a list of sites (Full Account Backup is always strictly sequential)."""
        if not scope.is_valid():
            raise ValidationError("Yedekleme kapsamı boş olamaz: public_html veya SQL seçilmelidir.")
        if not sites:
            return []

        if scope.mode == BackupMode.FULL_ACCOUNT:
            if int(concurrency) > 1:
                logger.info(
                    "Full Account Backup modu her zaman sırayla çalışır; eş zamanlılık 1 olarak kilitlendi."
                )
            workers = 1
        else:
            workers = max(MIN_CONCURRENCY, min(MAX_CONCURRENCY, int(concurrency)))
        delay_sec = max(float(MIN_SITE_DELAY_SECONDS), min(float(MAX_SITE_DELAY_SECONDS), float(site_delay_seconds)))
        cancel = cancel_event or threading.Event()
        target_dir = target_dir.expanduser().resolve()
        target_dir.mkdir(parents=True, exist_ok=True)

        detected_whm_version = UNKNOWN_WHM_VERSION
        if not cancel.is_set():
            try:
                with self._new_whm_client() as whm:
                    detected_whm_version = whm.get_whm_version()
            except Exception as exc:
                logger.warning(
                    "Yedekleme başlangıcında WHM/cPanel sürüm tespiti başarısız oldu (%s): %s",
                    self.server.host,
                    redact_secrets(str(exc)),
                )
                detected_whm_version = UNKNOWN_WHM_VERSION

        run_id: int | None = None
        if self.db is not None:
            if self.server.id is not None:
                self.db.update_server_version(self.server.id, detected_whm_version)
            run_id = self.db.create_backup_run(
                server_id=self.server.id,
                server_name=self.server.name,
                scope=scope.label,
                concurrency=workers,
                target_dir=str(target_dir),
                total_sites=len(sites),
                whm_version=detected_whm_version,
            )

        logger.info(
            "Toplu yedekleme başlatıldı: %d site | Kapsam: %s | WHM/cPanel: %s | Eş zamanlılık: %d | Site arası bekleme: %.1f sn | Hedef: %s",
            len(sites),
            scope.label,
            detected_whm_version,
            workers,
            delay_sec,
            target_dir,
        )

        speed_tracker = _SpeedTracker()
        start_mono = time.monotonic()
        state_lock = threading.Lock()
        pace_lock = threading.Lock()
        next_site_start = 0.0
        site_progress_map: dict[str, int] = {s.domain: 0 for s in sites}
        completed_count = 0
        failed_count = 0
        total_count = len(sites)

        def emit_progress(
            site: SiteInfo,
            status: BackupStatus,
            pct: int,
            detail: str = "",
            bytes_delta: int = 0,
        ) -> None:
            nonlocal completed_count, failed_count
            pct_clamped = max(0, min(100, int(pct)))
            total_bytes, bps = speed_tracker.record(bytes_delta)
            with state_lock:
                site_progress_map[site.domain] = pct_clamped
                overall = int(round(sum(site_progress_map.values()) / max(1, total_count)))
                elapsed = max(0.1, time.monotonic() - start_mono)
                eta: float | None = None
                if overall >= 3 and overall < 100:
                    eta = elapsed * (100.0 - overall) / float(overall)
                elif overall >= 100:
                    eta = 0.0
                evt = BackupProgressEvent(
                    domain=site.domain,
                    username=site.username,
                    status=status,
                    site_progress=pct_clamped,
                    detail=detail,
                    bytes_delta=bytes_delta,
                    total_downloaded_bytes=total_bytes,
                    speed_bps=bps,
                    eta_seconds=eta,
                    completed_count=completed_count,
                    failed_count=failed_count,
                    total_count=total_count,
                    overall_progress=overall,
                )
            if progress_cb:
                progress_cb(evt)

        def run_paced_site(site: SiteInfo) -> SiteBackupResult:
            nonlocal next_site_start
            if delay_sec > 0.0 and not cancel.is_set():
                with pace_lock:
                    now = time.monotonic()
                    if next_site_start == 0.0:
                        wait_for = 0.0
                        next_site_start = now + delay_sec
                    else:
                        wait_for = max(0.0, next_site_start - now)
                        next_site_start = max(now, next_site_start) + delay_sec
                if wait_for > 0.0:
                    emit_progress(
                        site,
                        BackupStatus.QUEUED,
                        0,
                        f"Hız sınırı beklemesi ({wait_for:.1f} sn)...",
                        0,
                    )
                    if cancel.wait(wait_for):
                        return SiteBackupResult(
                            site=site,
                            status=BackupStatus.CANCELLED,
                            whm_version=detected_whm_version,
                            started_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            error_message="Bekleme sırasında kullanıcı tarafından durduruldu.",
                        )
            return self._backup_single_site(
                site,
                target_dir,
                scope,
                cancel,
                emit_progress,
                whm_version=detected_whm_version,
            )

        for site in sites:
            emit_progress(site, BackupStatus.QUEUED, 0, "Sırada bekliyor")

        results: list[SiteBackupResult] = []
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="whm-bkp") as pool:
            future_map = {pool.submit(run_paced_site, site): site for site in sites}
            for fut in as_completed(future_map):
                site = future_map[fut]
                try:
                    res = fut.result()
                except Exception as exc:
                    err_msg = redact_secrets(str(exc))
                    logger.error("Beklenmeyen iş parçacığı hatası (%s): %s", site.domain, err_msg)
                    res = SiteBackupResult(
                        site=site,
                        status=BackupStatus.FAILED,
                        whm_version=detected_whm_version,
                        error_message=err_msg,
                        started_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    )

                with state_lock:
                    if res.status == BackupStatus.COMPLETED:
                        completed_count += 1
                    elif res.status == BackupStatus.FAILED:
                        failed_count += 1

                final_pct = 100 if res.status == BackupStatus.COMPLETED else site_progress_map.get(site.domain, 0)
                emit_progress(site, res.status, final_pct, res.error_message or res.status.value)

                if self.db is not None and run_id is not None:
                    self.db.record_site_backup(
                        run_id=run_id,
                        server_id=self.server.id,
                        server_name=self.server.name,
                        scope=scope.label,
                        result=res,
                    )

                results.append(res)
                if site_done_cb:
                    site_done_cb(res)

        total_bytes, _ = speed_tracker.snapshot()
        if cancel.is_set():
            run_status = "Durduruldu"
        elif failed_count == 0:
            run_status = "Tamamlandı"
        elif completed_count > 0:
            run_status = "Kısmen Tamamlandı"
        else:
            run_status = "Başarısız"

        if self.db is not None and run_id is not None:
            self.db.finish_backup_run(
                run_id=run_id,
                completed_sites=completed_count,
                failed_sites=failed_count,
                total_bytes=total_bytes,
                status=run_status,
            )

        logger.info(
            "Toplu yedekleme bitti (%s): %d başarılı, %d başarısız, toplam %d bayt.",
            run_status,
            completed_count,
            failed_count,
            total_bytes,
        )
        return results

    # ------------------------------------------------------------------
    # Single-Site Workflow
    # ------------------------------------------------------------------
    def _backup_single_site(
        self,
        site: SiteInfo,
        target_dir: Path,
        scope: BackupScope,
        cancel_event: threading.Event,
        emit_progress: Callable[[SiteInfo, BackupStatus, int, str, int], None],
        whm_version: str = UNKNOWN_WHM_VERSION,
    ) -> SiteBackupResult:
        started_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        t0 = time.monotonic()
        resolved_version = normalize_whm_version(whm_version)

        if cancel_event.is_set():
            return SiteBackupResult(
                site=site,
                status=BackupStatus.CANCELLED,
                whm_version=resolved_version,
                started_at=started_str,
                finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                error_message="Başlamadan önce durduruldu.",
            )

        validate_domain_name(site.domain)
        validate_cpanel_username(site.username)
        site_dir = create_unique_backup_dir(target_dir, site.domain)
        result = SiteBackupResult(
            site=site,
            status=BackupStatus.RUNNING,
            backup_mode=scope.mode,
            backup_dir=str(site_dir),
            started_at=started_str,
            whm_version=resolved_version,
        )

        # Progress budget allocation
        pub_weight = 65 if (scope.include_public_html and scope.include_databases) else (100 if scope.include_public_html else 0)
        sql_weight = 100 - pub_weight

        emit_progress(site, BackupStatus.RUNNING, 2, "Bağlantı hazırlanıyor", 0)
        logger.info(
            "[%s] Yedekleme başladı (mod: %s, kullanıcı: %s, hedef: %s)",
            site.domain,
            scope.mode.value,
            site.username,
            site_dir,
        )

        try:
            with self._new_whm_client() as whm:
                if scope.mode == BackupMode.FULL_ACCOUNT:
                    result.transport_used = "WHM API + cPanel UAPI Full Backup"
                    self._run_full_account_backup(
                        whm=whm,
                        site=site,
                        site_dir=site_dir,
                        result=result,
                        cancel_event=cancel_event,
                        emit_progress=emit_progress,
                    )
                    result.total_bytes = result.full_backup_size
                else:
                    mode = self._resolve_transport_mode()
                    use_ssh = mode in (TransportMode.SSH, TransportMode.AUTO)
                    ssh_client: SSHBackupClient | None = None
                    if use_ssh:
                        try:
                            ssh_client = SSHBackupClient(self.server, ssh_secret=self.ssh_secret)
                            ssh_client.connect()
                            result.transport_used = "SSH + WHM API"
                        except SSHTransportError as exc:
                            if mode == TransportMode.SSH:
                                raise
                            logger.warning(
                                "[%s] SSH bağlantısı başarısız, WHM/cPanel API yöntemine geçiliyor: %s",
                                site.domain,
                                exc,
                            )
                            result.warnings.append(f"SSH kullanılamadı, API moduna geçildi: {exc}")
                            ssh_client = None

                    try:
                        if ssh_client is not None:
                            self._run_site_via_ssh(
                                whm=whm,
                                ssh=ssh_client,
                                site=site,
                                site_dir=site_dir,
                                scope=scope,
                                pub_weight=pub_weight,
                                sql_weight=sql_weight,
                                result=result,
                                cancel_event=cancel_event,
                                emit_progress=emit_progress,
                            )
                        else:
                            result.transport_used = "WHM API + cPanel SSO"
                            self._run_site_via_api(
                                whm=whm,
                                site=site,
                                site_dir=site_dir,
                                scope=scope,
                                pub_weight=pub_weight,
                                sql_weight=sql_weight,
                                result=result,
                                cancel_event=cancel_event,
                                emit_progress=emit_progress,
                            )
                    finally:
                        if ssh_client is not None:
                            ssh_client.close()
                    result.total_bytes = result.public_html_size + result.sql_total_size

            result.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            result.duration_seconds = time.monotonic() - t0

            emit_progress(site, BackupStatus.VERIFYING, 99, "SHA-256 ve manifest oluşturuluyor", 0)
            checksum_path, manifest_path, restore_path = write_backup_artifacts(
                site_dir=site_dir,
                server_host=self.server.host,
                scope=scope,
                result=result,
            )
            result.checksum_file = str(checksum_path)
            result.manifest_file = str(manifest_path)
            result.restore_guide_file = str(restore_path)

            result.verified = True
            result.status = BackupStatus.COMPLETED
            emit_progress(site, BackupStatus.COMPLETED, 100, "Doğrulandı ve tamamlandı", 0)
            if scope.mode == BackupMode.FULL_ACCOUNT:
                logger.info(
                    "[%s] Full Account Backup tamamlandı (%s) | Arşiv: %s (%d B) | Sunucu temizliği: %s | SHA-256 & manifest yazıldı | %.1f sn",
                    site.domain,
                    result.transport_used,
                    Path(result.full_backup_archive).name,
                    result.full_backup_size,
                    "OK" if result.remote_archive_cleaned else "UYARI",
                    result.duration_seconds,
                )
            else:
                logger.info(
                    "[%s] Yedekleme tamamlandı (%s) | public_html: %d B | SQL: %d dosya (%d B) | SHA-256 & manifest yazıldı | %.1f sn",
                    site.domain,
                    result.transport_used,
                    result.public_html_size,
                    len(result.sql_files),
                    result.sql_total_size,
                    result.duration_seconds,
                )
            return result

        except BackupCancelledError as exc:
            err_msg = redact_secrets(str(exc)) or "Kullanıcı tarafından durduruldu."
            self._cleanup_partial_local_files(site_dir, reason=err_msg)
            result.public_html_zip = ""
            result.public_html_size = 0
            result.sql_files.clear()
            result.sql_total_size = 0
            result.full_backup_archive = ""
            result.full_backup_size = 0
            result.total_bytes = 0
            if not site_dir.exists():
                result.backup_dir = ""
            result.status = BackupStatus.CANCELLED
            result.verified = False
            result.error_message = err_msg
            result.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            result.duration_seconds = time.monotonic() - t0
            logger.warning("[%s] Yedekleme iptal edildi.", site.domain)
            return result

        except Exception as exc:
            err_msg = redact_secrets(str(exc))
            self._cleanup_partial_local_files(site_dir, reason=err_msg)
            result.public_html_zip = ""
            result.public_html_size = 0
            result.sql_files.clear()
            result.sql_total_size = 0
            result.full_backup_archive = ""
            result.full_backup_size = 0
            result.total_bytes = 0
            if not site_dir.exists():
                result.backup_dir = ""
            result.status = BackupStatus.FAILED
            result.verified = False
            result.error_message = err_msg
            result.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            result.duration_seconds = time.monotonic() - t0
            logger.error("[%s] Yedekleme BAŞARISIZ: %s", site.domain, err_msg)
            return result

    # ------------------------------------------------------------------
    # Optional Mode: Full cPanel Account Backup (Root & Reseller via UAPI)
    # ------------------------------------------------------------------
    def _check_full_backup_space_and_quota(
        self,
        whm: WHMClient,
        site: SiteInfo,
        site_dir: Path,
        result: SiteBackupResult,
    ) -> int:
        """Verify user quota, server partition free space, and local disk space before starting.

        Returns the estimated required space in bytes.
        """
        quota_info = whm.get_account_quota_info(site.username)
        used_bytes = quota_info.get("bytes_used")
        if used_bytes is None or used_bytes <= 0:
            used_bytes = int(max(0.0, site.disk_used_mb) * 1024 * 1024)

        estimated_needed = max(
            FULL_BACKUP_MIN_FREE_BYTES,
            int(used_bytes * FULL_BACKUP_SPACE_SAFETY_MULTIPLIER),
        )

        # 1) User cPanel Quota check (fullbackup_to_homedir writes into user's homedir)
        byte_limit = quota_info.get("byte_limit")
        bytes_remaining = quota_info.get("bytes_remaining")
        if byte_limit is None and site.disk_limit:
            limit_mb = parse_disk_usage_mb(site.disk_limit)
            if limit_mb > 0:
                byte_limit = int(limit_mb * 1024 * 1024)
                bytes_remaining = max(0, byte_limit - used_bytes)

        if byte_limit is not None and bytes_remaining is not None and bytes_remaining < estimated_needed:
            raise WHMError(
                f"Yetersiz cPanel kullanıcı disk kotası ({site.username}): "
                f"kalan kota {format_bytes(bytes_remaining)}, tahmini gereken {format_bytes(estimated_needed)} "
                f"(kullanım: {format_bytes(used_bytes)} / limit: {format_bytes(byte_limit)})."
            )

        # 2) Server partition free space check via WHM API 1 `getdiskusage`
        try:
            partitions = whm.get_server_disk_usage()
        except WHMPermissionError:
            warn = (
                "Sunucu disk bölümü bilgisi (getdiskusage) reseller yetkisi nedeniyle okunamadı; "
                "kullanıcı kotası ve yerel disk alanı doğrulandı."
            )
            logger.warning("[%s] %s", site.domain, warn)
            result.warnings.append(warn)
            partitions = []
        except WHMError as exc:
            warn = f"Sunucu disk bölümü kontrolü alınamadı: {redact_secrets(str(exc))}"
            logger.warning("[%s] %s", site.domain, warn)
            result.warnings.append(warn)
            partitions = []

        if partitions:
            expected_mount = "/" + site.partition.strip("/")
            matched = next((p for p in partitions if p["mount"] == expected_mount), None)
            if matched is None:
                matched = next((p for p in partitions if p["mount"] == "/"), None)
            if matched is not None:
                avail_bytes = int(matched["available_bytes"])
                pct_used = float(matched["percentage"])
                if pct_used >= FULL_BACKUP_MAX_SERVER_PARTITION_PCT or avail_bytes < estimated_needed:
                    raise WHMError(
                        f"Yetersiz sunucu disk alanı ({matched['mount']}): "
                        f"boş {format_bytes(avail_bytes)} (doluluk %{pct_used:.1f}), "
                        f"tahmini gereken {format_bytes(estimated_needed)}."
                    )

        # 3) Local computer free disk space check
        local_free = shutil.disk_usage(site_dir).free
        if local_free < estimated_needed:
            raise WHMError(
                f"Yetersiz yerel disk alanı ({site_dir}): "
                f"boş {format_bytes(local_free)}, tahmini gereken {format_bytes(estimated_needed)}."
            )

        logger.info(
            "[%s] Disk & kota ön kontrolü geçti (hesap: %s, tahmini gerek: %s, yerel boş: %s).",
            site.domain,
            format_bytes(used_bytes),
            format_bytes(estimated_needed),
            format_bytes(local_free),
        )
        return estimated_needed

    def _run_full_account_backup(
        self,
        whm: WHMClient,
        site: SiteInfo,
        site_dir: Path,
        result: SiteBackupResult,
        cancel_event: threading.Event,
        emit_progress: Callable[[SiteInfo, BackupStatus, int, str, int], None],
    ) -> None:
        """Execute official cPanel Full Account Backup workflow safely."""
        if cancel_event.is_set():
            raise BackupCancelledError("Full Account Backup başlatılmadan önce durduruldu.")

        # 1) Verify WHM privileges (Root or authorized Reseller) & account `backup` feature
        emit_progress(site, BackupStatus.RUNNING, 4, "Yetki ve özellik kontrolü yapılıyor", 0)
        privs = whm.get_privileges()
        if result.whm_version == UNKNOWN_WHM_VERSION and privs.whm_version != UNKNOWN_WHM_VERSION:
            result.whm_version = normalize_whm_version(privs.whm_version)
        if not privs.is_root:
            missing: list[str] = []
            if not privs.can_run_cpanel_api:
                missing.append("cpanel-api")
            if not privs.can_create_user_session:
                missing.append("create-user-session")
            if missing:
                raise WHMPermissionError(
                    f"Full Account Backup için zorunlu WHM ACL yetkileri eksik ({', '.join(missing)}). "
                    "İşlem güvenli şekilde durduruldu."
                )

        has_backup_feature = whm.check_account_feature(site.username, "backup")
        if has_backup_feature is False:
            raise WHMPermissionError(
                f"'{site.username}' cPanel hesabında tam hesap yedeği ('backup') özelliği kapalı. "
                "İşlem güvenli şekilde durduruldu."
            )

        # 2) Pre-flight server disk, user quota, and local disk space checks
        emit_progress(site, BackupStatus.RUNNING, 8, "Sunucu disk, kota ve yerel disk kontrol ediliyor", 0)
        self._check_full_backup_space_and_quota(whm, site, site_dir, result)

        # 3) Snapshot pre-existing backups so we NEVER collide with or delete user's existing backups
        emit_progress(site, BackupStatus.RUNNING, 12, "Mevcut sunucu yedekleri kontrol ediliyor", 0)
        existing_entries = whm.list_full_backups(site.username)
        for entry in existing_entries:
            if str(entry.get("status", "")).lower() in IN_PROGRESS_BACKUP_STATUSES:
                raise WHMError(
                    f"'{site.username}' hesabı için sunucuda halihazırda devam eden bir tam yedekleme "
                    f"bulundu ({entry.get('file', 'bilinmiyor')}). Çakışmayı önlemek için işlem durduruldu."
                )

        pre_existing_files: set[str] = {
            str(entry["file"]) for entry in existing_entries if entry.get("file")
        }
        baseline_verified = True
        try:
            pre_existing_files.update(whm.list_homedir_full_backup_files(site.username, strict=True))
        except (WHMAuthenticationError, WHMPermissionError):
            raise
        except WHMError as base_exc:
            baseline_verified = False
            warn = (
                f"Ana dizin ön kontrolü tamamlanamadı ({redact_secrets(str(base_exc))}); "
                "güvenlik amacıyla işlem sonunda sunucu arşivi otomatik silinmeyecek."
            )
            logger.warning("[%s] %s", site.domain, warn)
            result.warnings.append(warn)

        max_pre_existing_ts = max((int(e.get("time") or 0) for e in existing_entries), default=0)

        # 4) Trigger official cPanel UAPI `Backup::fullbackup_to_homedir`
        emit_progress(site, BackupStatus.RUNNING, 16, "Sunucuda tam hesap yedeği başlatılıyor", 0)
        start_data = whm.start_full_account_backup(site.username)
        remote_backup_triggered = True
        pid_str = str(start_data.get("pid") or "").strip()
        expected_start_file = str(start_data.get("file") or start_data.get("archive") or "").strip()
        logger.info(
            "[%s] Resmi cPanel fullbackup_to_homedir başlatıldı (kullanıcı: %s%s). "
            "Not: E-posta, DNS, SSL ve tüm hesap verileri dahildir.",
            site.domain,
            site.username,
            f", PID: {pid_str}" if pid_str else "",
        )

        # 5) Wait STRICTLY until server-side archive creation completes via authoritative API status
        deadline = time.monotonic() + self.full_backup_timeout
        created_archive: str | None = None
        detected_remote_archive: str | None = None
        ownership_verified = True
        unknown_status_polls = 0
        poll_count = 0

        try:
            while True:
                if cancel_event.is_set():
                    raise BackupCancelledError("Sunucu yedek oluşturma aşamasında kullanıcı tarafından durduruldu.")
                if time.monotonic() >= deadline:
                    raise WHMError(
                        f"Sunucu tarafındaki tam hesap yedeği zaman aşımına uğradı ({int(self.full_backup_timeout)} sn)."
                    )

                poll_count += 1
                entries = whm.list_full_backups(site.username)
                new_candidates: list[dict[str, object]] = []

                for entry in entries:
                    fname = str(entry.get("file") or "").strip()
                    if not fname or fname in pre_existing_files:
                        continue
                    try:
                        validate_full_backup_filename(fname, site.username)
                    except ValidationError:
                        continue
                    new_candidates.append(entry)

                if len(new_candidates) > 1:
                    names = ", ".join(str(c["file"]) for c in new_candidates)
                    raise WHMError(
                        f"Aynı anda birden fazla yeni tam yedek arşivi tespit edildi ({names}). "
                        "Yanlış arşiv indirmeyi veya silmeyi önlemek için işlem güvenli şekilde durduruldu."
                    )

                if new_candidates:
                    matched_new = new_candidates[0]
                    fname = str(matched_new["file"])
                    detected_remote_archive = fname

                    if expected_start_file and fname != expected_start_file:
                        raise WHMError(
                            f"Beklenmeyen tam yedek arşivi tespit edildi (beklenen: {expected_start_file}, bulunan: {fname})."
                        )

                    entry_pid = str(matched_new.get("pid") or "").strip()
                    if pid_str and entry_pid and pid_str != entry_pid:
                        raise WHMError(
                            f"Sunucu arşivi PID uyuşmazlığı ({fname}: beklenen PID {pid_str}, bulunan {entry_pid})."
                        )

                    status = str(matched_new.get("status") or "unknown").lower()
                    status_verified = bool(matched_new.get("status_verified"))
                    if status in FAILED_BACKUP_STATUSES:
                        raise WHMError(
                            f"Sunucu tarafındaki tam hesap yedekleme başarısız oldu ({fname}, durum: {status})."
                        )
                    if status in IN_PROGRESS_BACKUP_STATUSES:
                        unknown_status_polls = 0
                        pct = min(44, 18 + poll_count * 2)
                        emit_progress(
                            site,
                            BackupStatus.RUNNING,
                            pct,
                            f"Sunucu tam yedeği oluşturuyor ({fname})...",
                            0,
                        )
                    elif status_verified and status in COMPLETED_BACKUP_STATUSES:
                        unknown_status_polls = 0
                        try:
                            entry_ts = int(matched_new.get("time") or 0)
                        except (TypeError, ValueError):
                            entry_ts = 0
                        if max_pre_existing_ts > 0 and entry_ts > 0 and entry_ts <= max_pre_existing_ts:
                            ownership_verified = False

                        # Authoritative status is complete; confirm file exists and size has stabilized
                        info_1 = whm.get_file_information(site.username, fname)
                        size_1 = int(info_1.get("size", 0)) if (info_1 and str(info_1.get("size", "")).isdigit()) else 0
                        if size_1 > 0:
                            if self.full_backup_stability_seconds > 0:
                                if cancel_event.wait(self.full_backup_stability_seconds):
                                    raise BackupCancelledError("Arşiv kararlılık kontrolünde durduruldu.")
                                info_2 = whm.get_file_information(site.username, fname)
                                size_2 = int(info_2.get("size", 0)) if (info_2 and str(info_2.get("size", "")).isdigit()) else 0
                                if size_2 == size_1 and size_2 > 0:
                                    created_archive = fname
                                    break
                            else:
                                created_archive = fname
                                break
                        emit_progress(
                            site,
                            BackupStatus.RUNNING,
                            45,
                            "Sunucu arşiv tamamlanması doğrulanıyor...",
                            0,
                        )
                    else:
                        unknown_status_polls += 1
                        logger.warning(
                            "[%s] Sunucu tam yedek durumu resmi API tarafından doğrulanamadı (%s, durum: %s, deneme %d/3).",
                            site.domain,
                            fname,
                            status,
                            unknown_status_polls,
                        )
                        emit_progress(
                            site,
                            BackupStatus.RUNNING,
                            42,
                            "Yetkili tamamlanma durumu bekleniyor...",
                            0,
                        )
                        if unknown_status_polls >= 3:
                            raise WHMError(
                                f"Tam yedekleme tamamlanma durumu resmi API tarafından güvenilir biçimde "
                                f"doğrulanamadı ({fname}, durum: {status}). Erken indirmeyi önlemek için işlem durduruldu."
                            )
                else:
                    pct = min(40, 16 + poll_count * 2)
                    emit_progress(site, BackupStatus.RUNNING, pct, "Sunucu tam yedeği bekleniyor...", 0)

                if cancel_event.wait(self.full_backup_poll_interval):
                    raise BackupCancelledError("Sunucu yedek bekleme aşamasında kullanıcı tarafından durduruldu.")

            if created_archive is None:
                raise WHMError("Sunucu tarafında oluşturulan tam yedek arşivi tespit edilemedi.")
            safe_archive_name = validate_full_backup_filename(created_archive, site.username)

            # 6) Re-check exact archive size and local disk space before downloading
            remote_info = whm.get_file_information(site.username, safe_archive_name)
            remote_abs_path = (
                str(remote_info.get("fullpath") or "").strip()
                if remote_info
                else ""
            ) or f"{site.home_dir_guess}/{safe_archive_name}"
            remote_size = (
                int(remote_info.get("size", 0))
                if (remote_info and str(remote_info.get("size", "")).isdigit())
                else 0
            )
            initial_remote_mtime = remote_info.get("mtime") if remote_info else None

            if remote_size > 0:
                local_free_now = shutil.disk_usage(site_dir).free
                needed_for_download = int(remote_size * 1.05)
                if local_free_now < needed_for_download:
                    raise WHMError(
                        f"İndirme öncesi yerel disk alanı yetersiz: arşiv boyutu {format_bytes(remote_size)}, "
                        f"yerel boş alan {format_bytes(local_free_now)}."
                    )
        except BackupCancelledError as exc:
            if remote_backup_triggered:
                warn = (
                    f"Tam hesap yedekleme sunucuda başlatıldığı için ({detected_remote_archive or site.username}), "
                    "arka planda oluşan veya oluşacak .tar.gz arşivi sunucu ev dizininde bırakıldı; gerekirse manuel kontrol edin."
                )
                logger.warning("[%s] %s", site.domain, warn)
                result.warnings.append(warn)
                raise BackupCancelledError(f"{exc} ({warn})") from exc
            raise
        except Exception:
            if remote_backup_triggered:
                warn = (
                    f"Sunucu tarafında tam yedekleme başlatılmış olabilir ({detected_remote_archive or site.username}); "
                    "güvenlik nedeniyle sunucu ev dizininde oluşan hiçbir arşiv otomatik silinmedi."
                )
                logger.warning("[%s] %s", site.domain, warn)
                result.warnings.append(warn)
            raise

        final_archive = ensure_within_directory(site_dir, site_dir / safe_archive_name)
        part_archive = ensure_within_directory(site_dir, site_dir / f"{safe_archive_name}.part")

        def _create_cpanel_session() -> CPanelSessionClient:
            login_url, sec_token = whm.create_user_session(site.username, service="cpaneld")
            sess = CPanelSessionClient(
                login_url=login_url,
                cp_security_token=sec_token,
                ca_bundle_path=self.server.ca_bundle_path,
                transport=self._cpanel_transport,
                allowed_hosts={whm.host},
                expected_port=whm.cpanel_port,
            )
            sess.redeem()
            return sess

        # 7) Download unmodified `.tar.gz` and verify size + gzip CRC32 + tar integrity
        def _download_and_verify() -> tuple[int, int]:
            downloaded_so_far = 0

            def _on_chunk(delta: int, expected: int | None) -> None:
                nonlocal downloaded_so_far
                downloaded_so_far += delta
                denom = expected or remote_size
                if denom and denom > 0:
                    frac = min(1.0, downloaded_so_far / float(denom))
                    pct = int(48 + 42 * frac)
                else:
                    pct = 70
                emit_progress(site, BackupStatus.RUNNING, pct, f"{safe_archive_name} indiriliyor", delta)

            with _create_cpanel_session() as sess:
                sess.download_remote_file(
                    remote_abs_path=remote_abs_path,
                    dest_part_path=part_archive,
                    progress_cb=_on_chunk,
                    cancel_event=cancel_event,
                )

            emit_progress(site, BackupStatus.VERIFYING, 92, ".tar.gz arşiv bütünlüğü doğrulanıyor", 0)
            local_size = part_archive.stat().st_size
            if remote_size > 0 and local_size != remote_size:
                raise IntegrityVerificationError(
                    f"{safe_archive_name} boyut uyuşmazlığı (beklenen: {remote_size} B, indirilen: {local_size} B)."
                )
            members, _ = verify_tar_gz_archive(part_archive)
            return local_size, members

        try:
            local_size, member_count = self._with_retry(
                _download_and_verify,
                cancel_event=cancel_event,
                label=f"{site.domain} Full Account Backup indirme",
            )
        except BackupCancelledError as cancel_exc:
            warn = (
                f"İndirme kullanıcı tarafından iptal edildiği için sunucudaki arşiv "
                f"otomatik silinmedi: {safe_archive_name}"
            )
            logger.warning("[%s] %s", site.domain, warn)
            result.warnings.append(warn)
            raise BackupCancelledError(f"{cancel_exc} ({warn})") from cancel_exc
        except Exception:
            # Do NOT delete the remote archive if local download/verification failed; inform user clearly
            warn = (
                f"İndirme veya doğrulama başarısız olduğu için sunucudaki geçici arşiv "
                f"otomatik silinmedi: {safe_archive_name}"
            )
            logger.warning("[%s] %s", site.domain, warn)
            result.warnings.append(warn)
            raise

        # Atomically promote verified `.tar.gz` without modifying a single byte
        part_archive.replace(final_archive)
        result.full_backup_archive = str(final_archive)
        result.full_backup_size = local_size
        logger.info(
            "[%s] %s doğrulandı (%d tar öğesi, %d bayt).",
            site.domain,
            safe_archive_name,
            member_count,
            local_size,
        )

        # 8) Clean up ONLY the archive proven to be created by this run, ONLY AFTER successful verification
        if safe_archive_name not in pre_existing_files:
            emit_progress(site, BackupStatus.CLEANING, 96, "Sunucudaki geçici tam yedek temizleniyor", 0)
            try:
                post_entries = whm.list_full_backups(site.username)
                post_homedir = whm.list_homedir_full_backup_files(site.username, strict=True)
                post_all = {str(e.get("file") or "").strip() for e in post_entries if e.get("file")} | post_homedir
                all_new_files = post_all - pre_existing_files
                post_info = whm.get_file_information(site.username, safe_archive_name)
                post_size = (
                    int(post_info.get("size", 0))
                    if (post_info and str(post_info.get("size", "")).isdigit())
                    else 0
                )
                post_mtime = post_info.get("mtime") if post_info else None
                mtime_ok = (
                    initial_remote_mtime is None
                    or post_mtime is None
                    or post_mtime == initial_remote_mtime
                )

                if (
                    baseline_verified
                    and ownership_verified
                    and all_new_files == {safe_archive_name}
                    and post_info is not None
                    and post_size == local_size
                    and mtime_ok
                ):
                    cleaned = whm.delete_full_backup_archive(site.username, safe_archive_name)
                    result.remote_archive_cleaned = cleaned
                    if cleaned:
                        logger.info("[%s] Sunucudaki geçici tam yedek temizlendi: %s", site.domain, safe_archive_name)
                    else:
                        warn = f"Sunucudaki geçici tam yedek otomatik silinemedi: {safe_archive_name}"
                        logger.warning("[%s] %s", site.domain, warn)
                        result.warnings.append(warn)
                else:
                    result.remote_archive_cleaned = False
                    warn = (
                        f"Sunucu arşivi ({safe_archive_name}) için sahiplik veya tutarlılık doğrulaması kesinleşemediğinden "
                        "güvenlik nedeniyle sunucudan otomatik silinmedi."
                    )
                    logger.warning("[%s] %s", site.domain, warn)
                    result.warnings.append(warn)
            except Exception as clean_exc:
                result.remote_archive_cleaned = False
                warn = f"Geçici tam yedek temizleme uyarısı ({safe_archive_name}): {redact_secrets(str(clean_exc))}"
                logger.warning("[%s] %s", site.domain, warn)
                result.warnings.append(warn)

    # ------------------------------------------------------------------
    # Transport A: WHM API 1 + cPanel UAPI/API2 + SSO Session
    # ------------------------------------------------------------------
    def _run_site_via_api(
        self,
        whm: WHMClient,
        site: SiteInfo,
        site_dir: Path,
        scope: BackupScope,
        pub_weight: int,
        sql_weight: int,
        result: SiteBackupResult,
        cancel_event: threading.Event,
        emit_progress: Callable[[SiteInfo, BackupStatus, int, str, int], None],
    ) -> None:
        def _create_cpanel_session() -> CPanelSessionClient:
            login_url, sec_token = whm.create_user_session(site.username, service="cpaneld")
            sess = CPanelSessionClient(
                login_url=login_url,
                cp_security_token=sec_token,
                ca_bundle_path=self.server.ca_bundle_path,
                transport=self._cpanel_transport,
                allowed_hosts={whm.host},
                expected_port=whm.cpanel_port,
            )
            sess.redeem()
            return sess

        # 1) public_html backup
        if scope.include_public_html:
            self._backup_public_html_api(
                whm=whm,
                session_factory=_create_cpanel_session,
                site=site,
                site_dir=site_dir,
                pub_weight=pub_weight,
                result=result,
                cancel_event=cancel_event,
                emit_progress=emit_progress,
            )

        # 2) Individual MySQL/MariaDB SQL dumps
        if scope.include_databases:
            self._backup_databases_api(
                whm=whm,
                session_factory=_create_cpanel_session,
                site=site,
                site_dir=site_dir,
                base_pct=pub_weight,
                sql_weight=sql_weight,
                compress_sql=scope.compress_sql,
                result=result,
                cancel_event=cancel_event,
                emit_progress=emit_progress,
            )

    def _backup_public_html_api(
        self,
        whm: WHMClient,
        session_factory: Callable[[], CPanelSessionClient],
        site: SiteInfo,
        site_dir: Path,
        pub_weight: int,
        result: SiteBackupResult,
        cancel_event: threading.Event,
        emit_progress: Callable[[SiteInfo, BackupStatus, int, str, int], None],
    ) -> None:
        if cancel_event.is_set():
            raise BackupCancelledError("public_html yedeklemesi durduruldu.")

        emit_progress(site, BackupStatus.RUNNING, max(5, int(pub_weight * 0.08)), "public_html kontrol ediliyor", 0)
        entries = whm.list_public_html_entries(site.username)
        final_zip = ensure_within_directory(site_dir, site_dir / "public_html.zip")
        part_zip = ensure_within_directory(site_dir, site_dir / "public_html.zip.part")

        # Handle completely empty public_html cleanly without failing
        if not entries:
            logger.info("[%s] public_html klasörü boş; boş geçerli arşiv oluşturuluyor.", site.domain)
            with zipfile.ZipFile(part_zip, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("public_html/", "")
            verify_zip_archive(part_zip)
            part_zip.replace(final_zip)
            result.public_html_zip = str(final_zip)
            result.public_html_size = final_zip.stat().st_size
            emit_progress(site, BackupStatus.RUNNING, pub_weight, "public_html (boş) doğrulandı", 0)
            return

        temp_archive = validate_temp_archive_filename(
            f"whmbkp_tmp_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}.zip"
        )
        remote_abs_path: str | None = None

        try:
            emit_progress(
                site,
                BackupStatus.RUNNING,
                max(8, int(pub_weight * 0.15)),
                "public_html sunucuda sıkıştırılıyor",
                0,
            )
            remote_abs_path = self._with_retry(
                lambda: whm.compress_public_html(site.username, temp_archive),
                cancel_event=cancel_event,
                label=f"{site.domain} public_html sıkıştırma",
            )
            if cancel_event.is_set():
                raise BackupCancelledError("Sıkıştırma sonrasında işlem durduruldu.")

            remote_info = whm.get_file_information(site.username, temp_archive)
            remote_size = int(remote_info.get("size", 0)) if (remote_info and str(remote_info.get("size", "")).isdigit()) else 0

            def _download_and_verify() -> tuple[int, int]:
                downloaded_so_far = 0

                def _on_chunk(delta: int, expected: int | None) -> None:
                    nonlocal downloaded_so_far
                    downloaded_so_far += delta
                    denom = expected or remote_size
                    if denom and denom > 0:
                        frac = min(1.0, downloaded_so_far / float(denom))
                        pct = int(pub_weight * (0.20 + 0.70 * frac))
                    else:
                        pct = int(pub_weight * 0.60)
                    emit_progress(site, BackupStatus.RUNNING, pct, "public_html.zip indiriliyor", delta)

                with session_factory() as sess:
                    sess.download_remote_file(
                        remote_abs_path=remote_abs_path or f"{site.home_dir_guess}/{temp_archive}",
                        dest_part_path=part_zip,
                        progress_cb=_on_chunk,
                        cancel_event=cancel_event,
                    )

                emit_progress(site, BackupStatus.VERIFYING, int(pub_weight * 0.94), "ZIP bütünlüğü doğrulanıyor", 0)
                members, _ = verify_zip_archive(part_zip)
                local_size = part_zip.stat().st_size
                if remote_size > 0 and local_size != remote_size:
                    raise IntegrityVerificationError(
                        f"public_html.zip boyut uyuşmazlığı (beklenen: {remote_size} B, indirilen: {local_size} B)."
                    )
                return local_size, members

            local_size, member_count = self._with_retry(
                _download_and_verify,
                cancel_event=cancel_event,
                label=f"{site.domain} public_html.zip indirme",
            )
            part_zip.replace(final_zip)
            result.public_html_zip = str(final_zip)
            result.public_html_size = local_size
            logger.info("[%s] public_html.zip doğrulandı (%d öğe, %d bayt).", site.domain, member_count, local_size)
            emit_progress(site, BackupStatus.RUNNING, pub_weight, "public_html.zip doğrulandı", 0)

        finally:
            # ALWAYS remove temporary archive from server even on error or cancel!
            if remote_abs_path is not None:
                emit_progress(site, BackupStatus.CLEANING, max(0, pub_weight - 2), "Sunucudaki geçici arşiv temizleniyor", 0)
                try:
                    cleaned = whm.delete_temp_archive(site.username, temp_archive)
                    if cleaned:
                        logger.info("[%s] Sunucudaki geçici arşiv temizlendi: %s", site.domain, temp_archive)
                    else:
                        warn = f"Sunucudaki geçici arşiv otomatik silinemedi: {temp_archive}"
                        logger.warning("[%s] %s", site.domain, warn)
                        result.warnings.append(warn)
                except Exception as clean_exc:
                    warn = f"Geçici arşiv temizleme uyarısı ({temp_archive}): {redact_secrets(str(clean_exc))}"
                    logger.warning("[%s] %s", site.domain, warn)
                    result.warnings.append(warn)

    def _backup_databases_api(
        self,
        whm: WHMClient,
        session_factory: Callable[[], CPanelSessionClient],
        site: SiteInfo,
        site_dir: Path,
        base_pct: int,
        sql_weight: int,
        compress_sql: bool,
        result: SiteBackupResult,
        cancel_event: threading.Event,
        emit_progress: Callable[[SiteInfo, BackupStatus, int, str, int], None],
    ) -> None:
        if cancel_event.is_set():
            raise BackupCancelledError("SQL yedeklemesi durduruldu.")

        emit_progress(site, BackupStatus.RUNNING, base_pct + 2, "Veritabanları listeleniyor", 0)
        databases = self._with_retry(
            lambda: whm.list_account_databases(site.username),
            cancel_event=cancel_event,
            label=f"{site.domain} veritabanı listesi",
        )
        result.databases = list(databases)

        if not databases:
            logger.info("[%s] Hesaba ait MySQL/MariaDB veritabanı yok, SQL adımı tamamlandı.", site.domain)
            emit_progress(site, BackupStatus.RUNNING, base_pct + sql_weight, "Veritabanı bulunamadı (0)", 0)
            return

        sql_dir = ensure_within_directory(site_dir, site_dir / "sql")
        sql_dir.mkdir(parents=True, exist_ok=True)

        total_dbs = len(databases)
        with session_factory() as sess:
            for idx, db_name in enumerate(databases, start=1):
                if cancel_event.is_set():
                    raise BackupCancelledError("Veritabanı dışa aktarımı durduruldu.")
                safe_db = validate_database_name(db_name)
                sql_filename = safe_local_filename(safe_db, ".sql")
                part_sql = ensure_within_directory(sql_dir, sql_dir / f"{sql_filename}.part")

                step_base = base_pct + int(sql_weight * ((idx - 1) / total_dbs))
                step_end = base_pct + int(sql_weight * (idx / total_dbs))

                def _dump_one(
                    active_sess: CPanelSessionClient = sess,
                    _idx: int = idx,
                    _safe_db: str = safe_db,
                    _part_sql: Path = part_sql,
                    _step_base: int = step_base,
                    _step_end: int = step_end,
                ) -> int:
                    def _on_chunk(delta: int, _expected: int | None) -> None:
                        mid = min(_step_end - 1, _step_base + max(1, (_step_end - _step_base) // 2))
                        emit_progress(
                            site,
                            BackupStatus.RUNNING,
                            mid,
                            f"SQL indiriliyor ({_idx}/{total_dbs}): {_safe_db}",
                            delta,
                        )

                    try:
                        active_sess.download_database_sql(
                            db_name=_safe_db,
                            dest_sql_part_path=_part_sql,
                            progress_cb=_on_chunk,
                            cancel_event=cancel_event,
                        )
                    except WHMAuthenticationError:
                        # Refresh expired SSO session once if a large backup took a long time
                        with session_factory() as fresh_sess:
                            fresh_sess.download_database_sql(
                                db_name=_safe_db,
                                dest_sql_part_path=_part_sql,
                                progress_cb=_on_chunk,
                                cancel_event=cancel_event,
                            )

                    emit_progress(site, BackupStatus.VERIFYING, _step_end - 1, f"SQL doğrulanıyor: {_safe_db}", 0)
                    return verify_sql_dump(_part_sql)

                self._with_retry(
                    _dump_one,
                    cancel_event=cancel_event,
                    label=f"{site.domain} SQL ({safe_db})",
                )
                final_path, final_size = self._finalize_verified_sql(
                    part_sql=part_sql,
                    sql_dir=sql_dir,
                    safe_db=safe_db,
                    compress_sql=compress_sql,
                    cancel_event=cancel_event,
                )
                result.sql_files.append(str(final_path))
                result.sql_total_size += final_size
                logger.info("[%s] Veritabanı doğrulandı: %s (%d bayt)", site.domain, final_path.name, final_size)
                emit_progress(site, BackupStatus.RUNNING, step_end, f"SQL tamamlandı ({idx}/{total_dbs})", 0)

    # ------------------------------------------------------------------
    # Transport B: Authorized SSH + WHM API (Discovery)
    # ------------------------------------------------------------------
    def _run_site_via_ssh(
        self,
        whm: WHMClient,
        ssh: SSHBackupClient,
        site: SiteInfo,
        site_dir: Path,
        scope: BackupScope,
        pub_weight: int,
        sql_weight: int,
        result: SiteBackupResult,
        cancel_event: threading.Event,
        emit_progress: Callable[[SiteInfo, BackupStatus, int, str, int], None],
    ) -> None:
        if scope.include_public_html:
            final_zip = ensure_within_directory(site_dir, site_dir / "public_html.zip")
            part_zip = ensure_within_directory(site_dir, site_dir / "public_html.zip.part")
            temp_archive = validate_temp_archive_filename(
                f"whmbkp_tmp_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}.zip"
            )

            def _ssh_pub() -> tuple[int, int]:
                downloaded = 0
                emit_progress(site, BackupStatus.RUNNING, max(8, int(pub_weight * 0.15)), "SSH: public_html sıkıştırılıyor", 0)

                def _on_chunk(delta: int, expected: int | None) -> None:
                    nonlocal downloaded
                    downloaded += delta
                    if expected and expected > 0:
                        frac = min(1.0, downloaded / float(expected))
                        pct = int(pub_weight * (0.20 + 0.72 * frac))
                    else:
                        pct = int(pub_weight * 0.60)
                    emit_progress(site, BackupStatus.RUNNING, pct, "SFTP: public_html.zip indiriliyor", delta)

                ssh.backup_public_html(
                    cpuser=site.username,
                    home_dir_guess=site.home_dir_guess,
                    temp_archive_filename=temp_archive,
                    dest_part_path=part_zip,
                    progress_cb=_on_chunk,
                    cancel_event=cancel_event,
                )
                emit_progress(site, BackupStatus.VERIFYING, int(pub_weight * 0.95), "ZIP bütünlüğü doğrulanıyor", 0)
                members, _ = verify_zip_archive(part_zip)
                return part_zip.stat().st_size, members

            local_size, members = self._with_retry(
                _ssh_pub,
                cancel_event=cancel_event,
                label=f"{site.domain} SSH public_html",
            )
            part_zip.replace(final_zip)
            result.public_html_zip = str(final_zip)
            result.public_html_size = local_size
            logger.info("[%s] SSH public_html.zip doğrulandı (%d öğe, %d bayt).", site.domain, members, local_size)
            emit_progress(site, BackupStatus.RUNNING, pub_weight, "public_html.zip doğrulandı", 0)

        if scope.include_databases:
            emit_progress(site, BackupStatus.RUNNING, pub_weight + 2, "Veritabanları listeleniyor", 0)
            databases = self._with_retry(
                lambda: whm.list_account_databases(site.username),
                cancel_event=cancel_event,
                label=f"{site.domain} veritabanı listesi",
            )
            result.databases = list(databases)

            if not databases:
                emit_progress(site, BackupStatus.RUNNING, pub_weight + sql_weight, "Veritabanı bulunamadı (0)", 0)
                return

            sql_dir = ensure_within_directory(site_dir, site_dir / "sql")
            sql_dir.mkdir(parents=True, exist_ok=True)
            total_dbs = len(databases)

            for idx, db_name in enumerate(databases, start=1):
                if cancel_event.is_set():
                    raise BackupCancelledError("SSH SQL dışa aktarımı durduruldu.")
                safe_db = validate_database_name(db_name)
                sql_filename = safe_local_filename(safe_db, ".sql")
                part_sql = ensure_within_directory(sql_dir, sql_dir / f"{sql_filename}.part")

                step_base = pub_weight + int(sql_weight * ((idx - 1) / total_dbs))
                step_end = pub_weight + int(sql_weight * (idx / total_dbs))

                def _ssh_db(
                    _idx: int = idx,
                    _safe_db: str = safe_db,
                    _part_sql: Path = part_sql,
                    _step_base: int = step_base,
                    _step_end: int = step_end,
                ) -> int:
                    def _on_chunk(delta: int, _expected: int | None) -> None:
                        mid = min(_step_end - 1, _step_base + max(1, (_step_end - _step_base) // 2))
                        emit_progress(
                            site,
                            BackupStatus.RUNNING,
                            mid,
                            f"SSH mysqldump ({_idx}/{total_dbs}): {_safe_db}",
                            delta,
                        )

                    ssh.dump_database_sql(
                        db_name=_safe_db,
                        dest_sql_part_path=_part_sql,
                        progress_cb=_on_chunk,
                        cancel_event=cancel_event,
                    )
                    emit_progress(site, BackupStatus.VERIFYING, _step_end - 1, f"SQL doğrulanıyor: {_safe_db}", 0)
                    return verify_sql_dump(_part_sql)

                self._with_retry(
                    _ssh_db,
                    cancel_event=cancel_event,
                    label=f"{site.domain} SSH SQL ({safe_db})",
                )
                final_path, final_size = self._finalize_verified_sql(
                    part_sql=part_sql,
                    sql_dir=sql_dir,
                    safe_db=safe_db,
                    compress_sql=scope.compress_sql,
                    cancel_event=cancel_event,
                )
                result.sql_files.append(str(final_path))
                result.sql_total_size += final_size
                emit_progress(site, BackupStatus.RUNNING, step_end, f"SQL tamamlandı ({idx}/{total_dbs})", 0)

    @staticmethod
    def _finalize_verified_sql(
        part_sql: Path,
        sql_dir: Path,
        safe_db: str,
        compress_sql: bool,
        cancel_event: threading.Event,
    ) -> tuple[Path, int]:
        """Atomically promote a verified `.sql.part` to `.sql` or verified `.sql.gz`."""
        if not compress_sql:
            final_sql = ensure_within_directory(sql_dir, sql_dir / safe_local_filename(safe_db, ".sql"))
            part_sql.replace(final_sql)
            return final_sql, final_sql.stat().st_size

        final_gz = ensure_within_directory(sql_dir, sql_dir / safe_local_filename(safe_db, ".sql.gz"))
        part_gz = ensure_within_directory(sql_dir, sql_dir / f"{final_gz.name}.part")
        try:
            with part_sql.open("rb") as src_fh, gzip.open(part_gz, "wb", compresslevel=6) as dst_fh:
                while True:
                    if cancel_event.is_set():
                        raise BackupCancelledError("SQL sıkıştırma işlemi durduruldu.")
                    chunk = src_fh.read(DOWNLOAD_CHUNK_SIZE)
                    if not chunk:
                        break
                    dst_fh.write(chunk)
            gz_size = verify_gzip_sql_dump(part_gz)
            part_gz.replace(final_gz)
            return final_gz, gz_size
        finally:
            for leftover in (part_sql, part_gz):
                if leftover.exists():
                    try:
                        leftover.unlink()
                    except OSError:
                        pass

    # ------------------------------------------------------------------
    # Retry & Local Partial Cleanup Helpers
    # ------------------------------------------------------------------
    def _with_retry(
        self,
        fn: Callable[[], object],
        cancel_event: threading.Event,
        label: str,
    ):
        last_exc: Exception | None = None
        for attempt in range(1, self.max_retries + 1):
            if cancel_event.is_set():
                raise BackupCancelledError("İşlem kullanıcı tarafından durduruldu.")
            try:
                return fn()
            except Exception as exc:
                last_exc = exc
                if not _is_retryable_error(exc) or attempt >= self.max_retries:
                    raise
                delay = self.retry_backoff * (2 ** (attempt - 1))
                logger.warning(
                    "%s başarısız oldu (deneme %d/%d), %.1f sn sonra yeniden denenecek: %s",
                    label,
                    attempt,
                    self.max_retries,
                    delay,
                    redact_secrets(str(exc)),
                )
                if cancel_event.wait(delay):
                    raise BackupCancelledError("Yeniden deneme beklenirken işlem durduruldu.") from exc
        if last_exc is not None:
            raise last_exc
        raise WHMError(f"{label} bilinmeyen nedenle başarısız oldu.")

    @staticmethod
    def _cleanup_partial_local_files(site_dir: Path, reason: str = "") -> None:
        """Remove partial/unverified files in the failed run's unique dir, or mark INCOMPLETE_BACKUP.txt."""
        if not site_dir.exists():
            return
        for artifact in sorted(site_dir.rglob("*"), reverse=True):
            if artifact.is_file() or artifact.is_symlink():
                try:
                    artifact.unlink()
                except OSError:
                    pass
            elif artifact.is_dir():
                try:
                    artifact.rmdir()
                except OSError:
                    pass
        if site_dir.exists():
            remaining = [p for p in site_dir.rglob("*") if p.is_file() or p.is_symlink()]
            if not remaining:
                try:
                    shutil.rmtree(site_dir, ignore_errors=True)
                except OSError:
                    pass
            else:
                marker = site_dir / "INCOMPLETE_BACKUP.txt"
                try:
                    marker.write_text(
                        "INCOMPLETE / FAILED BACKUP — DO NOT RESTORE\n"
                        "TAMAMLANMAMIS / BASARISIZ YEDEK — GERI YUKLEME YAPMAYIN\n\n"
                        f"Reason / Neden: {redact_secrets(reason) or 'Backup aborted or failed verification'}\n"
                        f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n",
                        encoding="utf-8",
                    )
                except OSError:
                    pass
