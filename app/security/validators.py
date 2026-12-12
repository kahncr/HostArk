"""Strict input validators, path traversal guards, and backup integrity verifiers."""

from __future__ import annotations

import gzip
import hashlib
import ipaddress
import re
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.api.errors import IntegrityVerificationError, ValidationError
from app.config import UNKNOWN_WHM_VERSION

# Strict allowlist patterns to prevent command injection and path traversal
_CPANEL_USER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_DB_NAME_RE = re.compile(r"^[A-Za-z0-9_$-]{1,64}$")
_TEMP_ARCHIVE_RE = re.compile(r"^whmbkp_tmp_[a-z0-9_]{8,64}\.zip$")
_FULL_BACKUP_ARCHIVE_RE = re.compile(
    r"^backup-\d{1,2}\.\d{1,2}\.\d{4}_\d{2}-\d{2}-\d{2}_([a-z0-9][a-z0-9_-]{0,31})\.tar\.gz$"
)
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_DISK_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGTP]?B?)\s*$", re.IGNORECASE)
_WHM_VERSION_RE = re.compile(r"^\d+(?:\.\d+){1,4}(?:[-._A-Za-z0-9]{0,20})?(?:\s+\(build\s+\d+\))?$")

_HTML_OR_ERROR_PREFIXES = (
    "<!doctype html",
    "<html",
    "<head",
    "<body",
    "{\"cpanelresult\"",
    "{\"metadata\"",
    "{\"status\":0",
    "<?xml",
)

_VALID_SQL_MARKERS = (
    "-- mysql dump",
    "-- mariadb dump",
    "-- mysqldump",
    "-- host:",
    "-- server version",
    "-- dump completed",
    "create table",
    "create database",
    "drop table",
    "insert into",
    "lock tables",
    "/*!40",
    "set @saved_cs_client",
    "set names ",
    "set sql_mode",
)


def normalize_and_validate_host(raw_host: str) -> str:
    """Validate and normalize a WHM/SSH host (strip optional https:// prefix)."""
    value = (raw_host or "").strip()
    if not value:
        raise ValidationError("Sunucu adresi boş olamaz.")

    if "://" in value:
        parsed = urlparse(value)
        if parsed.scheme.lower() not in ("https", "http"):
            raise ValidationError("Sunucu adresi yalnızca hostname, IP veya https:// formatında olmalıdır.")
        value = parsed.hostname or ""
    else:
        # Strip trailing slash or path if accidentally pasted
        if "/" in value or "\\" in value or " " in value:
            raise ValidationError("Sunucu adresinde geçersiz karakterler (boşluk veya yol ayırıcı) var.")
        # Handle host:port pasted without scheme (except IPv6)
        if value.count(":") == 1:
            value = value.split(":", 1)[0]

    value = value.strip().rstrip(".")
    if not value or len(value) > 253:
        raise ValidationError("Geçersiz sunucu adresi.")

    # Reject any shell or URL control characters
    if any(ch in value for ch in (";", "|", "&", "$", "`", "'", '"', "\n", "\r", "\t", " ")):
        raise ValidationError("Sunucu adresinde izin verilmeyen karakterler bulundu.")

    # Check IP address first
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass

    if not _DOMAIN_RE.match(value):
        raise ValidationError(f"Geçersiz sunucu hostname/IP adresi: {value}")
    return value


def validate_port(port: int, label: str = "Port") -> int:
    """Validate a TCP port number."""
    try:
        p = int(port)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{label} geçerli bir sayı olmalıdır.") from exc
    if not (1 <= p <= 65535):
        raise ValidationError(f"{label} 1 ile 65535 arasında olmalıdır.")
    return p


def validate_whm_username(username: str) -> str:
    """Validate a WHM or SSH username against injection."""
    user = (username or "").strip()
    if not user:
        raise ValidationError("Kullanıcı adı boş olamaz.")
    if not re.match(r"^[A-Za-z0-9._-]{1,64}$", user):
        raise ValidationError("Kullanıcı adı yalnızca harf, rakam, nokta, alt çizgi ve tire içerebilir.")
    return user


def validate_cpanel_username(username: str) -> str:
    """Validate a cPanel account username (strict lowercase allowlist)."""
    user = (username or "").strip().lower()
    if not _CPANEL_USER_RE.match(user):
        raise ValidationError(f"Geçersiz cPanel kullanıcı adı: {username!r}")
    return user


def validate_domain_name(domain: str) -> str:
    """Validate a domain name for safe API usage and local folder creation."""
    dom = (domain or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or ".." in dom or "/" in dom or "\\" in dom:
        raise ValidationError(f"Geçersiz domain adı: {domain!r}")
    if not _DOMAIN_RE.match(dom):
        raise ValidationError(f"Domain adı güvenlik doğrulamasından geçemedi: {domain!r}")
    return dom


def validate_database_name(db_name: str) -> str:
    """Validate a MySQL/MariaDB database name against command injection & traversal."""
    name = (db_name or "").strip()
    if not name or ".." in name or "/" in name or "\\" in name:
        raise ValidationError(f"Geçersiz veritabanı adı: {db_name!r}")
    if not _DB_NAME_RE.match(name):
        raise ValidationError(f"Veritabanı adı izin verilmeyen karakterler içeriyor: {db_name!r}")
    return name


def validate_temp_archive_filename(filename: str) -> str:
    """Ensure a remote temporary archive name matches our exact safe prefix pattern.

    This guarantees remote cleanup operations can NEVER delete user site files.
    """
    name = (filename or "").strip()
    if "/" in name or "\\" in name or ".." in name:
        raise ValidationError(f"Geçici arşiv adı yol ayırıcı içeremez: {filename!r}")
    if not _TEMP_ARCHIVE_RE.match(name):
        raise ValidationError(f"Geçici arşiv adı beklenen güvenli formatla eşleşmiyor: {filename!r}")
    return name


def validate_full_backup_filename(filename: str, cpuser: str) -> str:
    """Validate an official cPanel full backup filename (`backup-MM.DD.YYYY_HH-mm-ss_<user>.tar.gz`).

    Strict allowlist + username binding guarantees remote cleanup can only target
    a genuine cPanel full backup archive belonging to the specified account.
    """
    safe_user = validate_cpanel_username(cpuser)
    name = (filename or "").strip()
    if "/" in name or "\\" in name or ".." in name:
        raise ValidationError(f"Tam yedek arşiv adı yol ayırıcı içeremez: {filename!r}")
    match = _FULL_BACKUP_ARCHIVE_RE.match(name)
    if not match or match.group(1) != safe_user:
        raise ValidationError(
            f"Tam yedek arşiv adı beklenen resmi cPanel formatıyla eşleşmiyor ({safe_user}): {filename!r}"
        )
    return name


def ensure_within_directory(base_dir: Path, target_path: Path) -> Path:
    """Resolve target_path and guarantee it stays strictly inside base_dir (anti path-traversal)."""
    base_resolved = base_dir.resolve()
    target_resolved = target_path.resolve()
    try:
        target_resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise ValidationError(
            f"Path traversal engellendi: '{target_resolved}' hedefi '{base_resolved}' dışına çıkıyor."
        ) from exc
    return target_resolved


def safe_local_filename(name: str, suffix: str = "") -> str:
    """Create a validated single-segment local filename."""
    candidate = f"{name}{suffix}"
    if "/" in candidate or "\\" in candidate or ".." in candidate or not _SAFE_FILENAME_RE.match(candidate):
        raise ValidationError(f"Güvenli dosya adı oluşturulamadı: {candidate!r}")
    return candidate


_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

_SQL_HEADER_MARKERS = (
    "-- mysql dump",
    "-- mariadb dump",
    "-- mysqldump",
    "-- host:",
    "-- server version",
)

_SQL_ERROR_MARKERS = (
    "mysqldump: got error:",
    "mysqldump: error",
    "mariadb-dump: got error:",
    "mariadb-dump: error",
    "lost connection to mysql server",
    "error 2006 (",
    "error 2013 (",
)


def _is_unsafe_archive_member_path(raw_name: str) -> bool:
    """Return True if an archive member path attempts traversal, absolute, UNC, or Windows drive escape."""
    norm = raw_name.replace("\\", "/")
    if norm.startswith("/") or norm.startswith("//") or "/../" in f"/{norm}/":
        return True
    return bool(_WINDOWS_DRIVE_RE.match(norm))


def verify_zip_archive(zip_path: Path, expected_min_bytes: int = 22) -> tuple[int, int]:
    """Verify ZIP archive integrity (magic header, CRC32 of all entries, zip-slip check).

    Returns:
        (member_count, total_uncompressed_bytes)

    Raises:
        IntegrityVerificationError: If archive is missing, truncated, corrupted, or unsafe.
    """
    if not zip_path.exists() or not zip_path.is_file():
        raise IntegrityVerificationError(f"ZIP arşivi bulunamadı: {zip_path.name}")

    file_size = zip_path.stat().st_size
    if file_size < expected_min_bytes:
        raise IntegrityVerificationError(
            f"ZIP arşivi geçersiz veya eksik (boyut: {file_size} bayt)."
        )

    if not zipfile.is_zipfile(zip_path):
        raise IntegrityVerificationError("İndirilen dosya geçerli bir ZIP arşivi değil (bozuk veya HTML hata yanıtı olabilir).")

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            bad_member = zf.testzip()
            if bad_member is not None:
                raise IntegrityVerificationError(
                    f"ZIP bütünlük testi başarısız (bozuk CRC): {bad_member}"
                )
            infos = zf.infolist()
            total_uncompressed = 0
            for info in infos:
                if _is_unsafe_archive_member_path(info.filename):
                    raise IntegrityVerificationError(
                        f"ZIP arşivi güvensiz yol girdisi içeriyor: {info.filename}"
                    )
                total_uncompressed += info.file_size
            return len(infos), total_uncompressed
    except zipfile.BadZipFile as exc:
        raise IntegrityVerificationError(f"Bozuk ZIP arşivi: {exc}") from exc
    except OSError as exc:
        raise IntegrityVerificationError(f"ZIP dosyası okunamadı: {exc}") from exc


def verify_tar_gz_archive(archive_path: Path, expected_min_bytes: int = 100) -> tuple[int, int]:
    """Verify `.tar.gz` archive integrity in a single read-only streaming pass.

    Validates gzip header/CRC32/ISIZE, tar member headers, TAR-slip paths, and non-empty count
    without modifying the archive or decompressing twice.

    Returns:
        (member_count, total_uncompressed_bytes)

    Raises:
        IntegrityVerificationError: If missing, empty, HTML/JSON error, truncated, unsafe, or corrupted.
    """
    if not archive_path.exists() or not archive_path.is_file():
        raise IntegrityVerificationError(f".tar.gz arşivi bulunamadı: {archive_path.name}")

    file_size = archive_path.stat().st_size
    if file_size < expected_min_bytes:
        raise IntegrityVerificationError(
            f".tar.gz arşivi geçersiz veya eksik (boyut: {file_size} bayt)."
        )

    try:
        with archive_path.open("rb") as raw_fh:
            magic = raw_fh.read(2)
    except OSError as exc:
        raise IntegrityVerificationError(f".tar.gz dosyası okunamadı: {exc}") from exc

    if magic != b"\x1f\x8b":
        raise IntegrityVerificationError(
            "İndirilen dosya geçerli bir gzip/.tar.gz arşivi değil (bozuk veya HTML/hata yanıtı olabilir)."
        )

    # Single streaming pass: iterate tar headers through GzipFile, then drain trailing padding for CRC32/ISIZE
    try:
        member_count = 0
        total_uncompressed = 0
        with gzip.open(archive_path, "rb") as gz_fh:
            with tarfile.open(fileobj=gz_fh, mode="r|") as tf:
                for member in tf:
                    if _is_unsafe_archive_member_path(member.name):
                        raise IntegrityVerificationError(
                            f"TAR arşivi güvensiz yol girdisi içeriyor: {member.name}"
                        )
                    member_count += 1
                    total_uncompressed += max(0, int(member.size))
            while gz_fh.read(65536):
                pass
        if member_count == 0:
            raise IntegrityVerificationError(f".tar.gz arşivi boş (hiç öğe içermiyor): {archive_path.name}")
        return member_count, total_uncompressed
    except IntegrityVerificationError:
        raise
    except (tarfile.TarError, EOFError, OSError, gzip.BadGzipFile, zlib.error) as exc:
        raise IntegrityVerificationError(f"Bozuk veya yarım kalmış .tar.gz arşivi ({archive_path.name}): {exc}") from exc


def _validate_sql_head_and_tail(head_bytes: bytes, tail_bytes: bytes, label: str) -> None:
    """Validate SQL dump structure, reject HTML/mysqldump errors, and reject truncated dumps."""
    head_text = head_bytes.decode("utf-8", errors="replace").lstrip("\ufeff \t\r\n")
    head_lower = head_text.lower()
    tail_text = tail_bytes.decode("utf-8", errors="replace")
    tail_lower = tail_text.lower()

    for bad_prefix in _HTML_OR_ERROR_PREFIXES:
        if head_lower.startswith(bad_prefix):
            raise IntegrityVerificationError(
                f"SQL çıktısı yerine sunucu hata/oturum sayfası döndü: {label}"
            )

    for err_marker in _SQL_ERROR_MARKERS:
        if err_marker in head_lower or err_marker in tail_lower:
            raise IntegrityVerificationError(
                f"mysqldump dışa aktarım sırasında hata bildirdi: {label}"
            )

    combined = head_lower + "\n" + tail_lower
    if not any(marker in combined for marker in _VALID_SQL_MARKERS):
        raise IntegrityVerificationError(
            f"SQL dosyası geçerli MySQL/MariaDB dump başlığı veya SQL ifadesi içermiyor: {label}"
        )

    has_dump_header = any(hdr in head_lower for hdr in _SQL_HEADER_MARKERS)
    if has_dump_header:
        if "-- dump completed" not in tail_lower:
            raise IntegrityVerificationError(
                f"SQL yedeği yarım kalmış (bitiş imzası '-- Dump completed' bulunamadı): {label}"
            )
    else:
        stripped_tail = tail_text.rstrip()
        if not stripped_tail.endswith(";"):
            raise IntegrityVerificationError(
                f"SQL çıktısı tam bir SQL ifadesi ile sonlanmıyor (yarım kalmış olabilir): {label}"
            )


def verify_sql_dump(sql_path: Path) -> int:
    """Verify that an exported .sql file is valid, complete SQL and not an HTML/JSON/truncated dump.

    Returns:
        File size in bytes.

    Raises:
        IntegrityVerificationError: If file is empty, HTML/JSON error output, truncated, or lacks SQL markers.
    """
    if not sql_path.exists() or not sql_path.is_file():
        raise IntegrityVerificationError(f"SQL dosyası bulunamadı: {sql_path.name}")

    file_size = sql_path.stat().st_size
    if file_size == 0:
        raise IntegrityVerificationError(f"SQL çıktısı boş: {sql_path.name}")

    try:
        with sql_path.open("rb") as fh:
            head_bytes = fh.read(16384)
            if file_size > 16384:
                fh.seek(max(0, file_size - 4096))
                tail_bytes = fh.read(4096)
            else:
                tail_bytes = head_bytes
    except OSError as exc:
        raise IntegrityVerificationError(f"SQL dosyası okunamadı: {exc}") from exc

    # Reject binary gzip streams that accidentally were not decompressed
    if head_bytes.startswith(b"\x1f\x8b"):
        raise IntegrityVerificationError(f"SQL dosyası sıkıştırılmış (gzip) kalmış, çözülemedi: {sql_path.name}")

    _validate_sql_head_and_tail(head_bytes, tail_bytes, sql_path.name)
    return file_size


def verify_gzip_sql_dump(gz_path: Path) -> int:
    """Verify a `.sql.gz` file has valid gzip framing/CRC and complete SQL content inside.

    Returns:
        Compressed `.sql.gz` size in bytes.
    """
    if not gz_path.exists() or not gz_path.is_file():
        raise IntegrityVerificationError(f"Sıkıştırılmış SQL dosyası bulunamadı: {gz_path.name}")

    file_size = gz_path.stat().st_size
    if file_size == 0:
        raise IntegrityVerificationError(f"Sıkıştırılmış SQL dosyası boş: {gz_path.name}")

    head_chunks: list[bytes] = []
    head_len = 0
    tail_buf = b""
    total_uncompressed = 0

    try:
        with gzip.open(gz_path, "rb") as gz_fh:
            while True:
                chunk = gz_fh.read(65536)
                if not chunk:
                    break
                total_uncompressed += len(chunk)
                if head_len < 16384:
                    take = chunk[: 16384 - head_len]
                    head_chunks.append(take)
                    head_len += len(take)
                tail_buf = (tail_buf + chunk)[-4096:]
    except (OSError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
        raise IntegrityVerificationError(f"Bozuk .sql.gz arşivi ({gz_path.name}): {exc}") from exc

    if total_uncompressed == 0:
        raise IntegrityVerificationError(f"Sıkıştırılmış SQL içeriği boş: {gz_path.name}")

    _validate_sql_head_and_tail(b"".join(head_chunks), tail_buf, gz_path.name)
    return file_size


def compute_file_sha256(file_path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file using streaming reads."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def write_checksums_file(backup_dir: Path, artifact_paths: list[Path]) -> tuple[Path, list[dict[str, Any]]]:
    """Generate a standard `checksums.sha256` file inside `backup_dir`.

    Uses GNU coreutils / shasum compatible format: `<sha256>  <relative/posix/path>`.
    Note: Passing SHA-256 detects post-download file corruption or tampering,
    but does NOT by itself guarantee that a backup is complete or restorable.
    """
    base_resolved = backup_dir.resolve()
    entries: list[dict[str, Any]] = []
    lines: list[str] = []

    for artifact in sorted(artifact_paths, key=lambda p: p.as_posix()):
        resolved = ensure_within_directory(base_resolved, artifact)
        if not resolved.is_file():
            continue
        rel_posix = resolved.relative_to(base_resolved).as_posix()
        digest = compute_file_sha256(resolved)
        size_bytes = resolved.stat().st_size
        lines.append(f"{digest}  {rel_posix}")
        entries.append(
            {
                "path": rel_posix,
                "size_bytes": size_bytes,
                "sha256": digest,
            }
        )

    checksum_path = ensure_within_directory(base_resolved, base_resolved / "checksums.sha256")
    checksum_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return checksum_path, entries


def verify_checksums_file(backup_dir: Path, checksum_filename: str = "checksums.sha256") -> tuple[bool, list[str]]:
    """Verify every entry listed in `checksums.sha256` inside `backup_dir`.

    Returns:
        (all_verified, list_of_error_messages)
    """
    base_resolved = backup_dir.resolve()
    checksum_path = ensure_within_directory(base_resolved, base_resolved / checksum_filename)
    if not checksum_path.is_file():
        return False, [f"Checksum dosyası bulunamadı: {checksum_filename}"]

    issues: list[str] = []
    checked = 0
    for line_no, raw_line in enumerate(checksum_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            issues.append(f"Satır {line_no}: Geçersiz SHA-256 biçimi.")
            continue
        expected_hash, rel_path = parts[0].strip().lower(), parts[1].strip()
        if not re.match(r"^[0-9a-f]{64}$", expected_hash):
            issues.append(f"Satır {line_no}: Geçersiz SHA-256 özeti.")
            continue
        try:
            target = ensure_within_directory(base_resolved, base_resolved / rel_path)
        except ValidationError as exc:
            issues.append(f"Satır {line_no}: {exc}")
            continue
        if not target.is_file():
            issues.append(f"Eksik dosya: {rel_path}")
            continue
        actual_hash = compute_file_sha256(target)
        if actual_hash != expected_hash:
            issues.append(f"SHA-256 uyuşmazlığı: {rel_path}")
            continue
        checked += 1

    if checked == 0 and not issues:
        issues.append("Checksum dosyasında doğrulanacak girdi bulunamadı.")
    return len(issues) == 0, issues


def parse_disk_usage_mb(disk_used: str | int | float | None) -> float:
    """Convert WHM diskused strings like '245M', '1.2G', '512K' to megabytes."""
    if disk_used is None:
        return 0.0
    if isinstance(disk_used, (int, float)):
        return float(disk_used)
    text = str(disk_used).strip()
    if not text or text.lower() in ("unlimited", "n/a", "none"):
        return 0.0
    match = _DISK_SIZE_RE.match(text)
    if not match:
        return 0.0
    value = float(match.group(1))
    unit = match.group(2).upper()
    if unit in ("", "M", "MB"):
        return value
    if unit in ("K", "KB"):
        return value / 1024.0
    if unit in ("G", "GB"):
        return value * 1024.0
    if unit in ("T", "TB"):
        return value * 1024.0 * 1024.0
    if unit == "B":
        return value / (1024.0 * 1024.0)
    return value


def format_bytes(num_bytes: int | float) -> str:
    """Format byte counts into clean human-readable units."""
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} TB"


def format_speed(bytes_per_sec: float) -> str:
    """Format transfer rate into human-readable speed."""
    if bytes_per_sec <= 0:
        return "0 B/s"
    return f"{format_bytes(bytes_per_sec)}/s"


def format_duration(seconds: float | None) -> str:
    """Format seconds into HH:MM:SS or MM:SS."""
    if seconds is None or seconds < 0:
        return "--:--"
    total = int(round(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def normalize_whm_version(raw: Any) -> str:
    """Sanitize a detected WHM/cPanel version string or return `Unknown`."""
    if raw is None or isinstance(raw, (bool, dict, list, tuple, set)):
        return UNKNOWN_WHM_VERSION
    text = str(raw).strip()
    if not text or text.lower() in ("unknown", "none", "null", "n/a", "-"):
        return UNKNOWN_WHM_VERSION
    if not _WHM_VERSION_RE.match(text):
        return UNKNOWN_WHM_VERSION
    return text
