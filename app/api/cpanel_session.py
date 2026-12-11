"""Authenticated cPanel Single Sign-On session client for streaming downloads.

Follows official cPanel SSO documentation:
1. Redeem the one-time `url` from WHM API 1 `create_user_session(service='cpaneld')`
   to receive the `cpsession` cookie and active `cpsess##########` token.
2. Stream files from `/<cpsess>/download?skipencode=1&file=<remote_abs_path>`
3. Stream live MySQL/MariaDB SQL dumps from `/<cpsess>/getsqlbackup/<db>.sql.gz`
   (generated on-the-fly by cPanel with zero temporary files on server) and
   decompress locally into `.sql`.
"""

from __future__ import annotations

import gzip
import logging
import re
import shutil
import threading
import zlib
from collections.abc import Collection
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, quote, unquote, urljoin, urlparse

import httpx

from app.api.errors import (
    BackupCancelledError,
    IntegrityVerificationError,
    ValidationError,
    WHMAuthenticationError,
    WHMConnectionError,
    WHMError,
    WHMTLSVerificationError,
)
from app.api.whm_client import build_strict_ssl_context
from app.config import DEFAULT_DOWNLOAD_TIMEOUT, DOWNLOAD_CHUNK_SIZE
from app.security.logging_utils import redact_secrets, register_secret_for_redaction
from app.security.validators import normalize_and_validate_host, validate_database_name, validate_port

logger = logging.getLogger("whm_backup.cpanel_session")

_CPSESS_PATH_RE = re.compile(r"/(cpsess[0-9]+)/")


def _register_query_secrets_from_url(url: str) -> None:
    """Register secret query parameters (such as one-time SSO `session=`) for redaction."""
    parsed = urlparse(url)
    if not parsed.query:
        return
    params = parse_qs(parsed.query, keep_blank_values=False)
    for key, values in params.items():
        if key.lower() not in ("session", "token", "security_token", "cpsession"):
            continue
        for raw_val in values:
            val = raw_val.strip()
            if not val:
                continue
            register_secret_for_redaction(val)
            register_secret_for_redaction(unquote(val))
            register_secret_for_redaction(quote(val, safe=""))
            if ":" in val:
                suffix = val.split(":", 1)[1].strip()
                register_secret_for_redaction(suffix)


class CPanelSessionClient:
    """Short-lived authenticated cPanel HTTPS session for one account."""

    def __init__(
        self,
        login_url: str,
        cp_security_token: str,
        ca_bundle_path: str = "",
        timeout: float = DEFAULT_DOWNLOAD_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
        allowed_hosts: Collection[str] | None = None,
        expected_port: int | None = None,
    ) -> None:
        self.login_url = login_url
        self.cp_security_token = cp_security_token.strip("/")
        register_secret_for_redaction(self.cp_security_token)
        _register_query_secrets_from_url(login_url)

        parsed = urlparse(login_url)
        if parsed.scheme.lower() != "https" or not parsed.netloc or not parsed.hostname:
            raise WHMError("cPanel oturum URL'si güvenli HTTPS protokolünde değil.")
        if parsed.username is not None or parsed.password is not None:
            raise WHMError("cPanel oturum URL'si gömülü kimlik bilgisi içeremez.")

        self.host = normalize_and_validate_host(parsed.hostname)
        self.port = validate_port(parsed.port or 443, "cPanel Portu")
        if allowed_hosts is not None:
            normalized_allowed = {
                normalize_and_validate_host(str(h))
                for h in allowed_hosts
                if h and str(h).strip()
            }
            if self.host not in normalized_allowed:
                raise WHMError(
                    f"cPanel oturum URL'si izin verilmeyen bir sunucuya işaret ediyor ({self.host})."
                )
        if expected_port is not None:
            expected_valid = validate_port(expected_port, "cPanel Portu")
            if self.port != expected_valid:
                raise WHMError(
                    f"cPanel oturum URL portu beklenen cPanel portuyla eşleşmiyor ({self.port} != {expected_valid})."
                )

        host_netloc = f"[{self.host}]" if ":" in self.host else self.host
        self.origin = f"https://{host_netloc}:{parsed.port}" if parsed.port else f"https://{host_netloc}"
        self.ssl_context = build_strict_ssl_context(ca_bundle_path)
        self._timeout = timeout

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(timeout, connect=20.0),
            "follow_redirects": False,
            "headers": {"User-Agent": "HostArk/1.0"},
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        else:
            client_kwargs["verify"] = self.ssl_context

        self._client = httpx.Client(**client_kwargs)
        self._redeemed = False

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> CPanelSessionClient:
        self.redeem()
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def redeem(self) -> None:
        """Redeem the one-time SSO login URL with strict same-origin HTTPS redirect validation."""
        if self._redeemed:
            return

        current_url = self.login_url
        resp: httpx.Response | None = None
        for _ in range(6):
            try:
                resp = self._client.get(current_url, timeout=60.0)
            except Exception as exc:
                msg = redact_secrets(str(exc))
                if "ssl" in msg.lower() or "certificate" in msg.lower():
                    raise WHMTLSVerificationError(f"cPanel HTTPS sertifika doğrulaması başarısız: {msg}") from exc
                raise WHMConnectionError(f"cPanel SSO oturumu başlatılamadı: {msg}") from exc

            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("location") or ""
                if not location:
                    raise WHMError("cPanel SSO yönlendirmesinde Location başlığı eksik.")
                next_url = urljoin(str(resp.url), location)
                target = urlparse(next_url)
                if target.scheme.lower() != "https" or not target.hostname:
                    raise WHMError("cPanel SSO yönlendirmesi güvensiz HTTPS dışı bir hedefe işaret ediyor.")
                if target.username is not None or target.password is not None:
                    raise WHMError("cPanel SSO yönlendirmesi gömülü kimlik bilgisi içeremez.")
                target_host = normalize_and_validate_host(target.hostname)
                target_port = validate_port(target.port or 443, "cPanel Portu")
                if target_host != self.host or target_port != self.port:
                    raise WHMError(
                        f"cPanel SSO oturumunda farklı bir origin yönlendirmesi engellendi ({target_host}:{target_port})."
                    )
                _register_query_secrets_from_url(next_url)
                current_url = next_url
                continue
            break
        else:
            raise WHMError("cPanel SSO oturum açma yönlendirme sınırı aşıldı.")

        if resp is None:
            raise WHMError("cPanel SSO yanıtı alınamadı.")
        if resp.status_code in (401, 403):
            raise WHMAuthenticationError(f"cPanel SSO oturumu reddedildi (HTTP {resp.status_code}).")
        if resp.status_code >= 400:
            raise WHMError(f"cPanel SSO oturumu açılamadı (HTTP {resp.status_code}).")

        # Update security token if server redirected to a refreshed cpsess token
        final_url = str(resp.url)
        match = _CPSESS_PATH_RE.search(final_url)
        if match:
            self.cp_security_token = match.group(1)
            register_secret_for_redaction(self.cp_security_token)

        self._redeemed = True

    def download_remote_file(
        self,
        remote_abs_path: str,
        dest_part_path: Path,
        progress_cb: Callable[[int, int | None], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> int:
        """Stream a remote file via cPanel's `/<cpsess>/download` endpoint."""
        self.redeem()
        if not remote_abs_path.startswith("/"):
            raise WHMError("İndirilecek uzak dosya yolu mutlak olmalıdır.")

        encoded_path = quote(remote_abs_path, safe="/")
        url = f"{self.origin}/{self.cp_security_token}/download?skipencode=1&file={encoded_path}"
        return self._stream_to_file(
            url=url,
            dest_path=dest_part_path,
            reject_html=True,
            progress_cb=progress_cb,
            cancel_event=cancel_event,
        )

    def download_database_sql(
        self,
        db_name: str,
        dest_sql_part_path: Path,
        progress_cb: Callable[[int, int | None], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> int:
        """Download a live MySQL/MariaDB dump via `/<cpsess>/getsqlbackup/<db>.sql.gz` and decompress to `.sql`."""
        self.redeem()
        safe_db = validate_database_name(db_name)
        encoded_db = quote(safe_db, safe="")
        url = f"{self.origin}/{self.cp_security_token}/getsqlbackup/{encoded_db}.sql.gz"

        gz_temp_path = dest_sql_part_path.with_suffix(dest_sql_part_path.suffix + ".gz.part")
        try:
            self._stream_to_file(
                url=url,
                dest_path=gz_temp_path,
                reject_html=True,
                progress_cb=progress_cb,
                cancel_event=cancel_event,
            )

            if cancel_event and cancel_event.is_set():
                raise BackupCancelledError("Veritabanı indirmesi kullanıcı tarafından durduruldu.")

            # Inspect magic bytes: cPanel normally returns gzip, but handle plain SQL if transparently decoded
            with gz_temp_path.open("rb") as fh:
                magic = fh.read(2)

            if magic == b"\x1f\x8b":
                try:
                    with gzip.open(gz_temp_path, "rb") as gz_in, dest_sql_part_path.open("wb") as sql_out:
                        while True:
                            if cancel_event and cancel_event.is_set():
                                raise BackupCancelledError("SQL çözme işlemi durduruldu.")
                            chunk = gz_in.read(DOWNLOAD_CHUNK_SIZE)
                            if not chunk:
                                break
                            sql_out.write(chunk)
                except (OSError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
                    raise IntegrityVerificationError(
                        f"Veritabanı gzip akışı bozuk veya yarım kaldı ({safe_db}): {exc}"
                    ) from exc
            else:
                shutil.move(str(gz_temp_path), str(dest_sql_part_path))

            return dest_sql_part_path.stat().st_size
        finally:
            if gz_temp_path.exists():
                try:
                    gz_temp_path.unlink()
                except OSError:
                    pass

    def _stream_to_file(
        self,
        url: str,
        dest_path: Path,
        reject_html: bool,
        progress_cb: Callable[[int, int | None], None] | None,
        cancel_event: threading.Event | None,
    ) -> int:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        total_written = 0

        try:
            with self._client.stream("GET", url, timeout=self._timeout) as resp:
                if 300 <= resp.status_code < 400:
                    raise WHMAuthenticationError(
                        f"cPanel indirme isteği beklenmeyen bir yönlendirme (HTTP {resp.status_code}) döndürdü."
                    )
                if resp.status_code in (401, 403):
                    raise WHMAuthenticationError(
                        f"cPanel indirme oturumu yetkisiz (HTTP {resp.status_code})."
                    )
                if resp.status_code == 404:
                    raise WHMError("İndirilmek istenen dosya veya veritabanı cPanel üzerinde bulunamadı (HTTP 404).")
                if resp.status_code >= 400:
                    raise WHMError(f"cPanel indirme hatası (HTTP {resp.status_code}).")

                content_type = (resp.headers.get("content-type") or "").lower()
                if reject_html and "text/html" in content_type:
                    raise WHMAuthenticationError(
                        "cPanel dosya yerine HTML giriş/hata sayfası döndürdü (oturum süresi dolmuş veya yetki yok)."
                    )

                content_length_raw = resp.headers.get("content-length")
                expected_total = int(content_length_raw) if (content_length_raw and content_length_raw.isdigit()) else None

                with dest_path.open("wb") as out_fh:
                    for chunk in resp.iter_bytes(chunk_size=DOWNLOAD_CHUNK_SIZE):
                        if cancel_event and cancel_event.is_set():
                            raise BackupCancelledError("İndirme kullanıcı tarafından durduruldu.")
                        if not chunk:
                            continue
                        out_fh.write(chunk)
                        total_written += len(chunk)
                        if progress_cb:
                            progress_cb(len(chunk), expected_total)
        except (BackupCancelledError, WHMError, IntegrityVerificationError, ValidationError):
            if dest_path.exists():
                try:
                    dest_path.unlink()
                except OSError:
                    pass
            raise
        except Exception as exc:
            if dest_path.exists():
                try:
                    dest_path.unlink()
                except OSError:
                    pass
            msg = redact_secrets(str(exc))
            if "ssl" in msg.lower() or "certificate" in msg.lower():
                raise WHMTLSVerificationError(f"İndirme sırasında TLS doğrulama hatası: {msg}") from exc
            raise WHMConnectionError(f"İndirme bağlantısı kesildi: {msg}") from exc

        return total_written
