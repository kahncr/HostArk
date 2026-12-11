"""Optional authorized SSH/SFTP backup client (low server load, strict host keys).

Used ONLY when explicitly enabled and authorized on a server profile (typically root
or authorized SSH access). Never modifies original site files or databases:
- Compresses `public_html` with `nice -n 19 ionice -c 3` into a private `0700`
  directory (`mktemp -d -t whmbkp.XXXXXXXXXX`, umask 077) without dereferencing
  symlinks (`zip -y` or Python `S_IFLNK` fallback), downloads via SFTP, and ALWAYS
  cleans up ONLY that temporary directory and archive.
- Streams `mysqldump --single-transaction --quick --comments --routines --triggers --events`
  over SSH stdout compressed with gzip directly to local disk (zero remote temp disk)
  while concurrently draining stderr to avoid pipe deadlocks.
- Prevents command injection via strict input validation + `shlex.quote`.
- Enforces SSH host key verification against system + app `known_hosts` (`0600`).
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import logging
import shlex
import socket
import threading
import time
import zlib
from pathlib import Path
from typing import Any, Callable

import paramiko

from app.api.errors import (
    BackupCancelledError,
    IntegrityVerificationError,
    SSHTransportError,
)
from app.config import DOWNLOAD_CHUNK_SIZE, get_known_hosts_path, harden_file_permissions
from app.models import ServerConfig
from app.security.logging_utils import redact_secrets, register_secret_for_redaction
from app.security.validators import (
    normalize_and_validate_host,
    validate_cpanel_username,
    validate_database_name,
    validate_port,
    validate_temp_archive_filename,
    validate_whm_username,
)

logger = logging.getLogger("whm_backup.ssh")


def _drain_stream_bounded(stream: Any, sink: bytearray, max_bytes: int = 65536) -> None:
    """Read a Paramiko stream until EOF to prevent pipe/window deadlock while bounding memory."""
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8", errors="replace")
            remaining = max_bytes - len(sink)
            if remaining > 0:
                sink.extend(chunk[:remaining])
    except Exception:
        pass


def format_ssh_key_fingerprint(key: paramiko.PKey) -> str:
    """Return an OpenSSH-style SHA256 fingerprint string for user verification."""
    digest = hashlib.sha256(key.asbytes()).digest()
    b64 = base64.b64encode(digest).decode("ascii").rstrip("=")
    return f"{key.get_name()} SHA256:{b64}"


def fetch_server_host_key(host: str, port: int = 22, timeout: float = 15.0) -> tuple[paramiko.PKey, str]:
    """Fetch remote SSH server's public host key so user can inspect and explicitly trust it."""
    safe_host = normalize_and_validate_host(host)
    safe_port = validate_port(port, "SSH Portu")
    sock = socket.create_connection((safe_host, safe_port), timeout=timeout)
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        return key, format_ssh_key_fingerprint(key)
    finally:
        transport.close()


def save_trusted_host_key(host: str, port: int, key: paramiko.PKey, known_hosts_path: Path | None = None) -> None:
    """Persist a user-approved SSH host key into the app's known_hosts file (owner-only 0600)."""
    kh_path = known_hosts_path or get_known_hosts_path()
    kh_path.parent.mkdir(parents=True, exist_ok=True)
    host_keys = paramiko.HostKeys()
    if kh_path.exists():
        host_keys.load(str(kh_path))
    host_entry = f"[{host}]:{port}" if port != 22 else host
    host_keys.add(host_entry, key.get_name(), key)
    host_keys.save(str(kh_path))
    harden_file_permissions(kh_path)


class SSHBackupClient:
    """Authorized SSH/SFTP client with strict host key checks and command-injection guards."""

    def __init__(
        self,
        server: ServerConfig,
        ssh_secret: str | None = None,
        known_hosts_path: Path | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.host = normalize_and_validate_host(server.effective_ssh_host)
        self.port = validate_port(server.ssh_port, "SSH Portu")
        self.username = validate_whm_username(server.effective_ssh_username)
        self.key_path = (server.ssh_key_path or "").strip()
        self.use_password = bool(server.ssh_use_password)
        self.ssh_secret = (ssh_secret or "").strip()
        if self.ssh_secret:
            register_secret_for_redaction(self.ssh_secret)
        self.known_hosts_path = known_hosts_path or get_known_hosts_path()
        self.timeout = timeout
        self._client: paramiko.SSHClient | None = None

    def connect(self) -> None:
        if self._client is not None:
            return
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        if self.known_hosts_path.exists():
            client.load_host_keys(str(self.known_hosts_path))
        # Strict policy: NEVER auto-accept unknown SSH host keys silently
        client.set_missing_host_key_policy(paramiko.RejectPolicy())

        connect_kwargs: dict[str, Any] = {
            "hostname": self.host,
            "port": self.port,
            "username": self.username,
            "timeout": self.timeout,
            "banner_timeout": self.timeout,
            "auth_timeout": self.timeout,
            "allow_agent": not self.use_password,
            "look_for_keys": (not self.use_password) and (not self.key_path),
        }
        if self.use_password:
            if not self.ssh_secret:
                raise SSHTransportError("SSH parolası girilmemiş veya kimlik deposunda bulunamadı.")
            connect_kwargs["password"] = self.ssh_secret
        elif self.key_path:
            if not Path(self.key_path).is_file():
                raise SSHTransportError(f"SSH özel anahtar dosyası bulunamadı: {self.key_path}")
            connect_kwargs["key_filename"] = self.key_path
            if self.ssh_secret:
                connect_kwargs["passphrase"] = self.ssh_secret

        try:
            client.connect(**connect_kwargs)
            self._client = client
        except paramiko.SSHException as exc:
            client.close()
            msg = redact_secrets(str(exc))
            if "not found in known_hosts" in msg.lower():
                raise SSHTransportError(
                    f"SSH sunucu anahtarı (host key) güvenilenler listesinde değil ({self.host}:{self.port}). "
                    "Lütfen Sunucu Ayarları penceresinden SSH parmak izini doğrulayıp onaylayın."
                ) from exc
            raise SSHTransportError(f"SSH bağlantısı kurulamadı ({self.host}:{self.port}): {msg}") from exc
        except Exception as exc:
            client.close()
            raise SSHTransportError(f"SSH bağlantı hatası ({self.host}:{self.port}): {redact_secrets(str(exc))}") from exc

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None

    def __enter__(self) -> SSHBackupClient:
        self.connect()
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def test_connection(self) -> str:
        """Verify SSH authentication and check availability of zip/mysqldump tools."""
        self.connect()
        code, out, err = self._exec_command(
            "id -un && (command -v zip >/dev/null && echo ZIP_OK || echo ZIP_PYTHON_FALLBACK) "
            "&& (command -v mysqldump >/dev/null && echo MYSQLDUMP_OK || echo MYSQLDUMP_MISSING)"
        )
        if code != 0:
            raise SSHTransportError(f"SSH test komutu başarısız: {redact_secrets(err)}")
        return out.strip()

    def _exec_command(
        self,
        command: str,
        timeout: float = 120.0,
        cancel_event: threading.Event | None = None,
    ) -> tuple[int, str, str]:
        if self._client is None:
            self.connect()
        if self._client is None:
            raise SSHTransportError("SSH istemcisi başlatılamadı.")
        _, stdout, stderr = self._client.exec_command(command, timeout=timeout)  # nosec B601 - inputs allowlist-validated & shlex.quoted
        channel = stdout.channel
        out_buf = bytearray()
        err_buf = bytearray()
        t_out = threading.Thread(target=_drain_stream_bounded, args=(stdout, out_buf, 1024 * 1024), daemon=True)
        t_err = threading.Thread(target=_drain_stream_bounded, args=(stderr, err_buf, 256 * 1024), daemon=True)
        t_out.start()
        t_err.start()

        deadline = time.monotonic() + max(1.0, float(timeout))
        while not channel.exit_status_ready():
            if cancel_event and cancel_event.is_set():
                channel.close()
                t_out.join(timeout=1.0)
                t_err.join(timeout=1.0)
                raise BackupCancelledError("SSH komutu kullanıcı tarafından durduruldu.")
            if time.monotonic() >= deadline:
                channel.close()
                t_out.join(timeout=1.0)
                t_err.join(timeout=1.0)
                raise SSHTransportError(f"SSH komutu zaman aşımına uğradı ({int(timeout)} sn).")
            time.sleep(0.05)

        t_out.join(timeout=5.0)
        t_err.join(timeout=5.0)
        exit_code = channel.recv_exit_status()
        out_data = out_buf.decode("utf-8", errors="replace")
        err_data = err_buf.decode("utf-8", errors="replace")
        return exit_code, out_data, err_data

    def _resolve_user_home_dir(self, cpuser: str, home_guess: str) -> str:
        safe_user = validate_cpanel_username(cpuser)
        cmd = f"getent passwd {shlex.quote(safe_user)} | cut -d: -f6"
        code, out, _ = self._exec_command(cmd, timeout=30.0)
        resolved = out.strip().splitlines()[0].strip() if (code == 0 and out.strip()) else home_guess
        if not resolved.startswith("/") or ".." in resolved or "\n" in resolved:
            raise SSHTransportError(f"Kullanıcı ev dizini doğrulanamadı: {safe_user}")
        return resolved.rstrip("/")

    def backup_public_html(
        self,
        cpuser: str,
        home_dir_guess: str,
        temp_archive_filename: str,
        dest_part_path: Path,
        progress_cb: Callable[[int, int | None], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> int:
        """Compress ONLY `<home>/public_html` under low CPU/IO priority, download via SFTP, and clean up."""
        self.connect()
        if self._client is None:
            raise SSHTransportError("SSH bağlantısı hazır değil.")
        safe_user = validate_cpanel_username(cpuser)
        safe_archive = validate_temp_archive_filename(temp_archive_filename)
        home_dir = self._resolve_user_home_dir(safe_user, home_dir_guess)

        if cancel_event and cancel_event.is_set():
            raise BackupCancelledError("SSH yedeklemesi durduruldu.")

        # Create a private 0700 temporary directory on the remote host via mktemp -d
        code, tmp_out, tmp_err = self._exec_command("umask 077 && mktemp -d -t whmbkp.XXXXXXXXXX", timeout=30.0)
        remote_tmp_dir = tmp_out.strip().splitlines()[0].strip() if (code == 0 and tmp_out.strip()) else ""
        if not remote_tmp_dir.startswith("/") or ".." in remote_tmp_dir or "whmbkp." not in remote_tmp_dir:
            raise SSHTransportError(f"Uzak geçici klasör oluşturulamadı: {redact_secrets(tmp_err)}")
        remote_tmp_zip = f"{remote_tmp_dir}/{safe_archive}"

        q_home = shlex.quote(home_dir)
        q_zip = shlex.quote(remote_tmp_zip)
        q_tmp_dir = shlex.quote(remote_tmp_dir)

        # Verify public_html directory exists (read-only)
        check_cmd = f"test -d {shlex.quote(home_dir + '/public_html')}"
        code, _, _ = self._exec_command(check_cmd, timeout=30.0)
        if code != 0:
            self._exec_command(f"rm -rf -- {q_tmp_dir}", timeout=30.0)
            raise SSHTransportError(f"public_html klasörü bulunamadı: {home_dir}/public_html")

        # Low-priority compression of ONLY public_html (includes hidden files, preserves symlinks without dereferencing)
        py_fallback = (
            "python3 -c "
            + shlex.quote(
                "import os, stat, sys, zipfile; "
                "src, dst = sys.argv[1], sys.argv[2]; "
                "zf = zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED, allowZip64=True); "
                "base = os.path.dirname(src.rstrip('/')); "
                "\ndef add_symlink(p):\n"
                "    zi = zipfile.ZipInfo(os.path.relpath(p, base))\n"
                "    zi.create_system = 3\n"
                "    zi.external_attr = (stat.S_IFLNK | 0o777) << 16\n"
                "    zf.writestr(zi, os.readlink(p))\n"
                "\nfor root, dirs, files in os.walk(src, followlinks=False):\n"
                "    rel_root = os.path.relpath(root, base)\n"
                "    if not dirs and not files:\n"
                "        zf.writestr(rel_root + '/', '')\n"
                "    for d in list(dirs):\n"
                "        dp = os.path.join(root, d)\n"
                "        if os.path.islink(dp):\n"
                "            add_symlink(dp)\n"
                "            dirs.remove(d)\n"
                "    for fn in files:\n"
                "        fp = os.path.join(root, fn)\n"
                "        if os.path.islink(fp):\n"
                "            add_symlink(fp)\n"
                "        elif os.path.isfile(fp):\n"
                "            zf.write(fp, os.path.relpath(fp, base))\n"
                "zf.close()"
            )
            + f" {shlex.quote(home_dir + '/public_html')} {q_zip}"
        )

        compress_cmd = (
            f"umask 077 && cd {q_home} && "
            f"if command -v zip >/dev/null 2>&1; then "
            f"  if command -v ionice >/dev/null 2>&1; then "
            f"    nice -n 19 ionice -c 3 zip -rq -y {q_zip} public_html; "
            f"  else "
            f"    nice -n 19 zip -rq -y {q_zip} public_html; "
            f"  fi; "
            f"else "
            f"  nice -n 19 {py_fallback}; "
            f"fi"
        )

        try:
            code, _, err = self._exec_command(compress_cmd, timeout=900.0, cancel_event=cancel_event)
            if code != 0:
                raise SSHTransportError(f"SSH public_html sıkıştırma hatası ({safe_user}): {redact_secrets(err)}")

            if cancel_event and cancel_event.is_set():
                raise BackupCancelledError("İndirme başlamadan durduruldu.")

            # Stream via SFTP with progress & cancel support
            dest_part_path.parent.mkdir(parents=True, exist_ok=True)
            sftp = self._client.open_sftp()
            total_written = 0
            try:
                stat_info = sftp.stat(remote_tmp_zip)
                expected_size = int(stat_info.st_size)
                with sftp.open(remote_tmp_zip, "rb") as r_fh, dest_part_path.open("wb") as l_fh:
                    r_fh.prefetch(expected_size)
                    while True:
                        if cancel_event and cancel_event.is_set():
                            raise BackupCancelledError("SFTP indirmesi kullanıcı tarafından durduruldu.")
                        chunk = r_fh.read(DOWNLOAD_CHUNK_SIZE)
                        if not chunk:
                            break
                        l_fh.write(chunk)
                        total_written += len(chunk)
                        if progress_cb:
                            progress_cb(len(chunk), expected_size)
            finally:
                sftp.close()

            return total_written
        except (BackupCancelledError, SSHTransportError):
            if dest_part_path.exists():
                try:
                    dest_part_path.unlink()
                except OSError:
                    pass
            raise
        except Exception as exc:
            if dest_part_path.exists():
                try:
                    dest_part_path.unlink()
                except OSError:
                    pass
            raise SSHTransportError(f"SFTP indirme hatası ({safe_user}): {redact_secrets(str(exc))}") from exc
        finally:
            # Always clean up ONLY our private mktemp directory & archive
            try:
                self._exec_command(f"rm -rf -- {q_tmp_dir}", timeout=30.0)
            except Exception as exc:
                logger.warning("SSH geçici arşiv temizlenemedi (%s): %s", safe_archive, exc)

    def dump_database_sql(
        self,
        db_name: str,
        dest_sql_part_path: Path,
        progress_cb: Callable[[int, int | None], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> int:
        """Stream a single MySQL/MariaDB database via `mysqldump | gzip` over SSH (zero remote temp files)."""
        self.connect()
        if self._client is None:
            raise SSHTransportError("SSH bağlantısı hazır değil.")
        safe_db = validate_database_name(db_name)

        if cancel_event and cancel_event.is_set():
            raise BackupCancelledError("SQL dışa aktarımı durduruldu.")

        # Use bash pipefail + --comments so mysqldump errors are never masked and footer marker is preserved
        dump_cmd = (
            "bash -o pipefail -c "
            + shlex.quote(
                f"nice -n 19 mysqldump --single-transaction --quick --comments --routines --triggers --events "
                f"-- {shlex.quote(safe_db)} | gzip -c"
            )
        )

        gz_temp_path = dest_sql_part_path.with_suffix(dest_sql_part_path.suffix + ".gz.part")
        dest_sql_part_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            # db_name is allowlist-validated and escaped with shlex.quote
            _, stdout, stderr = self._client.exec_command(dump_cmd, timeout=900.0)  # nosec B601
            channel = stdout.channel
            err_buf = bytearray()
            t_err = threading.Thread(target=_drain_stream_bounded, args=(stderr, err_buf, 65536), daemon=True)
            t_err.start()

            with gz_temp_path.open("wb") as gz_out:
                while True:
                    if cancel_event and cancel_event.is_set():
                        channel.close()
                        t_err.join(timeout=2.0)
                        raise BackupCancelledError("SQL akışı kullanıcı tarafından durduruldu.")
                    chunk = stdout.read(DOWNLOAD_CHUNK_SIZE)
                    if not chunk:
                        break
                    gz_out.write(chunk)
                    if progress_cb:
                        progress_cb(len(chunk), None)

            t_err.join(timeout=5.0)
            exit_status = channel.recv_exit_status()
            err_text = redact_secrets(err_buf.decode("utf-8", errors="replace").strip())
            if exit_status != 0:
                raise SSHTransportError(
                    f"mysqldump başarısız oldu ({safe_db}, çıkış kodu {exit_status}): {err_text or 'Bilinmeyen hata'}"
                )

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
                raise IntegrityVerificationError(f"SSH SQL gzip akışı bozuk ({safe_db}): {exc}") from exc

            return dest_sql_part_path.stat().st_size
        except (BackupCancelledError, SSHTransportError, IntegrityVerificationError):
            if dest_sql_part_path.exists():
                try:
                    dest_sql_part_path.unlink()
                except OSError:
                    pass
            raise
        finally:
            if gz_temp_path.exists():
                try:
                    gz_temp_path.unlink()
                except OSError:
                    pass
