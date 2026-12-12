"""Backup artifact generators: checksums.sha256, backup_manifest.json, and RESTORE.txt.

IMPORTANT: Never writes secrets, tokens, passwords, or session IDs into backup metadata.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import APP_NAME, APP_VERSION
from app.models import BackupMode, BackupScope, SiteBackupResult
from app.security.logging_utils import redact_secrets
from app.security.validators import ensure_within_directory, normalize_whm_version, write_checksums_file

INTEGRITY_DISCLAIMER_EN = (
    "Passing SHA-256 verification confirms that backup files have not been corrupted or "
    "altered since download. A valid checksum alone does NOT prove that a backup is "
    "complete or restorable; always test restores periodically in a staging environment."
)

INTEGRITY_DISCLAIMER_TR = (
    "SHA-256 doğrulamasının başarılı olması dosyaların indirme sonrasında bozulmadığını "
    "veya değiştirilmediğini gösterir; ancak tek başına yedeğin eksiksiz veya geri "
    "yüklenebilir olduğunu kanıtlamaz. Geri yükleme testlerini düzenli olarak yapın."
)

FULL_BACKUP_SENSITIVE_NOTICE_EN = (
    "SENSITIVE DATA WARNING: This Full cPanel Account Backup (.tar.gz) includes email "
    "accounts and messages, FTP accounts, DNS zones, SSL certificates/private keys, "
    "cron jobs, databases, logs, and all files in the account home directory. "
    "Store and handle this archive securely."
)

FULL_BACKUP_SENSITIVE_NOTICE_TR = (
    "HASSAS VERI UYARISI: Bu Tam cPanel Hesap Yedegi (.tar.gz); e-posta hesaplari ve "
    "mesajlari, FTP hesaplari, DNS kayitlari, SSL sertifikalari/ozel anahtarlari, "
    "cron gorevleri, veritabanlari ve ana dizindeki tum dosyalari icerir. "
    "Bu arsivi guvenli bir ortamda saklayin."
)


def write_backup_artifacts(
    site_dir: Path,
    server_host: str,
    scope: BackupScope,
    result: SiteBackupResult,
) -> tuple[Path, Path, Path]:
    """Write `checksums.sha256`, `backup_manifest.json`, and `RESTORE.txt` for a verified backup."""
    base_dir = site_dir.resolve()
    artifact_paths: list[Path] = []
    is_full = scope.mode == BackupMode.FULL_ACCOUNT

    if is_full and result.full_backup_archive:
        full_path = Path(result.full_backup_archive)
        if full_path.is_file():
            artifact_paths.append(full_path)
    else:
        if result.public_html_zip:
            pub_path = Path(result.public_html_zip)
            if pub_path.is_file():
                artifact_paths.append(pub_path)

        for sql_str in result.sql_files:
            sql_path = Path(sql_str)
            if sql_path.is_file():
                artifact_paths.append(sql_path)

    checksum_path, hashed_entries = write_checksums_file(base_dir, artifact_paths)

    # Enrich file list with artifact category
    manifest_files: list[dict[str, Any]] = []
    for entry in hashed_entries:
        rel = entry["path"]
        if is_full:
            kind = "full_cpanel_account_archive"
        elif rel == "public_html.zip":
            kind = "public_html_archive"
        else:
            kind = "mysql_dump"
        manifest_files.append(
            {
                "path": rel,
                "type": kind,
                "size_bytes": entry["size_bytes"],
                "sha256": entry["sha256"],
            }
        )

    backup_section: dict[str, Any] = {
        "backup_mode": scope.mode.value,
        "includes_sensitive_account_data": is_full,
        "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "started_at_local": result.started_at,
        "finished_at_local": result.finished_at,
        "duration_seconds": round(result.duration_seconds, 2),
        "transport_used": result.transport_used,
        "verified_after_download": True,
        "scope": {
            "mode": scope.mode.value,
            "include_public_html": True if is_full else scope.include_public_html,
            "include_databases": True if is_full else scope.include_databases,
            "compress_sql": False if is_full else scope.compress_sql,
        },
        "database_count": len(result.sql_files),
        "total_bytes": result.total_bytes,
    }
    if is_full:
        backup_section["remote_temp_archive_cleaned"] = result.remote_archive_cleaned

    manifest_data: dict[str, Any] = {
        "schema_version": "1.0",
        "generator": {
            "name": APP_NAME,
            "version": APP_VERSION,
        },
        "site": {
            "domain": result.site.domain,
            "cpanel_username": result.site.username,
            "whm_host": server_host,
            "whm_cpanel_version": normalize_whm_version(result.whm_version),
        },
        "backup": backup_section,
        "checksum_file": checksum_path.name,
        "files": manifest_files,
        "warnings": [redact_secrets(str(w)) for w in result.warnings],
        "integrity_disclaimer": {
            "en": INTEGRITY_DISCLAIMER_EN,
            "tr": INTEGRITY_DISCLAIMER_TR,
        },
    }
    if is_full:
        manifest_data["sensitive_data_notice"] = {
            "en": FULL_BACKUP_SENSITIVE_NOTICE_EN,
            "tr": FULL_BACKUP_SENSITIVE_NOTICE_TR,
        }

    manifest_path = ensure_within_directory(base_dir, base_dir / "backup_manifest.json")
    manifest_path.write_text(json.dumps(manifest_data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    restore_path = ensure_within_directory(base_dir, base_dir / "RESTORE.txt")
    restore_text = (
        _render_full_backup_restore_guide(result, manifest_files)
        if is_full
        else _render_website_restore_guide(result, scope, manifest_files)
    )
    restore_path.write_text(restore_text, encoding="utf-8")

    return checksum_path, manifest_path, restore_path


def _render_sha256_section() -> str:
    return (
        "------------------------------------------------------------------------\n"
        "1. SHA-256 INTEGRITY CHECK / SHA-256 BUTUNLUK DOGRULAMASI\n"
        "------------------------------------------------------------------------\n"
        "Linux:\n"
        "  sha256sum -c checksums.sha256\n\n"
        "macOS:\n"
        "  shasum -a 256 -c checksums.sha256\n\n"
        "Windows (PowerShell):\n"
        "  Get-Content checksums.sha256 | ForEach-Object {\n"
        "    $h, $p = $_ -split '  ', 2\n"
        "    $ok = ((Get-FileHash $p -Algorithm SHA256).Hash.ToLower() -eq $h.ToLower())\n"
        '    "$p : $(if ($ok) {\'OK\'} else {\'MISMATCH\'})"\n'
        "  }\n\n"
        "IMPORTANT / ONEMLI:\n"
        f"  [EN] {INTEGRITY_DISCLAIMER_EN}\n"
        f"  [TR] {INTEGRITY_DISCLAIMER_TR}\n\n"
    )


def _render_website_restore_guide(
    result: SiteBackupResult,
    scope: BackupScope,
    manifest_files: list[dict[str, Any]],
) -> str:
    domain = result.site.domain
    username = result.site.username
    whm_ver = normalize_whm_version(result.whm_version)
    sql_names = [f["path"] for f in manifest_files if f["type"] == "mysql_dump"]
    has_pub = any(f["type"] == "public_html_archive" for f in manifest_files)

    sql_list_str = "\n".join(f"  - {name}" for name in sql_names) if sql_names else "  (none / yok)"
    sql_restore_cmd = (
        "gunzip -c sql/<db>.sql.gz | mysql -u <db_user> -p <db_name>"
        if scope.compress_sql
        else "mysql -u <db_user> -p <db_name> < sql/<db>.sql"
    )

    return (
        f"========================================================================\n"
        f"WEBSITE BACKUP RESTORE & VERIFICATION GUIDE\n"
        f"WEB SITESI YEDEGI GERI YUKLEME VE DOGRULAMA REHBERI\n"
        f"========================================================================\n"
        f"Generator : {APP_NAME} v{APP_VERSION}\n"
        f"Mode      : Website Backup (public_html + SQL)\n"
        f"Domain    : {domain}\n"
        f"cPanel    : {username}\n"
        f"WHM/cPanel: {whm_ver}\n"
        f"Created   : {result.finished_at}\n"
        f"Scope     : {scope.label}\n"
        f"public_html.zip: {'YES' if has_pub else 'NO'}\n"
        f"SQL Dumps :\n{sql_list_str}\n\n"
        f"{_render_sha256_section()}"
        f"------------------------------------------------------------------------\n"
        f"2. RESTORE public_html FILES / public_html DOSYALARINI GERI YUKLEME\n"
        f"------------------------------------------------------------------------\n"
        f"  - Upload public_html.zip to the target cPanel account home directory.\n"
        f"  - Back up or move the existing public_html folder before extracting.\n"
        f"  - Extract public_html.zip so files land cleanly inside public_html/.\n"
        f"  - Verify hidden files (.htaccess) and permissions (dirs 755, files 644).\n\n"
        f"------------------------------------------------------------------------\n"
        f"3. RESTORE MYSQL / MARIADB DATABASES / VERITABANI GERI YUKLEME\n"
        f"------------------------------------------------------------------------\n"
        f"  - Create the target database & user in cPanel > MySQL Databases.\n"
        f"  - Import each file in sql/ via phpMyAdmin (Import) or SSH CLI:\n"
        f"      {sql_restore_cmd}\n"
        f"  - Update database credentials in wp-config.php / .env if changed.\n"
    )


def _render_full_backup_restore_guide(
    result: SiteBackupResult,
    manifest_files: list[dict[str, Any]],
) -> str:
    domain = result.site.domain
    username = result.site.username
    whm_ver = normalize_whm_version(result.whm_version)
    archive_name = manifest_files[0]["path"] if manifest_files else Path(result.full_backup_archive).name

    return (
        f"========================================================================\n"
        f"FULL CPANEL ACCOUNT BACKUP - SAFE RESTORE & VERIFICATION GUIDE\n"
        f"TAM CPANEL HESAP YEDEGI - GUVENLI GERI YUKLEME VE DOGRULAMA REHBERI\n"
        f"========================================================================\n"
        f"Generator : {APP_NAME} v{APP_VERSION}\n"
        f"Mode      : Full cPanel Account Backup (.tar.gz)\n"
        f"Domain    : {domain}\n"
        f"cPanel    : {username}\n"
        f"WHM/cPanel: {whm_ver}\n"
        f"Created   : {result.finished_at}\n"
        f"Archive   : {archive_name}\n"
        f"Auto-Restore: NOT PERFORMED (Manual / Guided Restore Only)\n\n"
        f"!!! SENSITIVE DATA NOTICE / HASSAS VERI UYARISI !!!\n"
        f"  [EN] {FULL_BACKUP_SENSITIVE_NOTICE_EN}\n"
        f"  [TR] {FULL_BACKUP_SENSITIVE_NOTICE_TR}\n\n"
        f"{_render_sha256_section()}"
        f"------------------------------------------------------------------------\n"
        f"2. ARCHIVE STRUCTURE CHECK (READ-ONLY) / ARSIV ICERIK KONTROLU\n"
        f"------------------------------------------------------------------------\n"
        f"  tar -tzf {archive_name} | head -n 30\n\n"
        f"------------------------------------------------------------------------\n"
        f"3. SAFE RESTORE VIA WHM (ROOT / SERVER ADMIN REQUIRED)\n"
        f"   WHM UZERINDEN GUVENLI GERI YUKLEME (ROOT YETKISI GEREKTIRIR)\n"
        f"------------------------------------------------------------------------\n"
        f"  [EN]\n"
        f"  Full cPanel account backups can only be restored with WHM root\n"
        f"  privileges (or by your hosting provider).\n"
        f"  Option A - WHM Web Interface:\n"
        f"    1. Verify target server has sufficient free disk space.\n"
        f"    2. Open WHM > Transfers > Transfer or Restore a cPanel Account.\n"
        f"    3. Choose 'Restore from a local cpmove file' or upload {archive_name}\n"
        f"       to /home on the target server.\n"
        f"    4. Review overwrite options carefully (test in staging first).\n"
        f"    5. After restore, verify websites, email, databases, DNS, and SSL,\n"
        f"       and reconfigure Two-Factor Authentication (2FA) if enabled.\n\n"
        f"  Option B - Root SSH CLI:\n"
        f"    1. Copy {archive_name} to /home on the target server (e.g. via scp).\n"
        f"    2. Run:\n"
        f"         /usr/local/cpanel/scripts/restorepkg /home/{archive_name}\n\n"
        f"  [TR]\n"
        f"  Tam cPanel hesap yedekleri yalnizca WHM root yetkisi ile (veya hosting\n"
        f"  saglayiciniz tarafindan) geri yuklenebilir. Bu uygulama otomatik geri\n"
        f"  yukleme yapmaz.\n"
        f"  Secenek A - WHM Arayuzu:\n"
        f"    1. Hedef sunucuda yeterli bos disk alani oldugunu dogrulayin.\n"
        f"    2. WHM > Transfers > Transfer or Restore a cPanel Account bolumunu acin.\n"
        f"    3. {archive_name} dosyasini secin veya hedef sunucuda /home dizinine yukleyin.\n"
        f"    4. Uzerine yazma seceneklerini dikkatle kontrol edin (once test ortaminda deneyin).\n"
        f"    5. Geri yukleme sonrasinda web sitesi, e-posta, veritabani, DNS, SSL\n"
        f"       ve gerekiyorsa 2FA ayarlarini dogrulayin.\n\n"
        f"  Secenek B - Root SSH CLI:\n"
        f"    1. {archive_name} dosyasini hedef sunucuda /home dizinine kopyalayin.\n"
        f"    2. Komutu calistirin:\n"
        f"         /usr/local/cpanel/scripts/restorepkg /home/{archive_name}\n\n"
        f"  Reseller / Paylasimli Hosting Notu:\n"
        f"    Root yetkiniz yoksa bu .tar.gz dosyasini hosting saglayiciniza iletip\n"
        f"    geri yukleme talep edebilir veya test ortaminda acarak yalnizca\n"
        f"    gereken dosya/veritabanlarini manuel olarak alabilirsiniz.\n"
    )
