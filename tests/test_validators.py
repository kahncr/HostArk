"""Unit tests for security validators, integrity verifiers, and log redaction."""

from __future__ import annotations

import gzip
import zipfile
from pathlib import Path

import pytest

from app.api.errors import IntegrityVerificationError, ValidationError
from app.security.logging_utils import redact_secrets, register_secret_for_redaction
from app.security.validators import (
    ensure_within_directory,
    normalize_and_validate_host,
    parse_disk_usage_mb,
    validate_cpanel_username,
    validate_database_name,
    validate_domain_name,
    validate_port,
    validate_temp_archive_filename,
    verify_sql_dump,
    verify_zip_archive,
)


def test_host_validation_accepts_valid_and_rejects_injection() -> None:
    assert normalize_and_validate_host("whm.example.com") == "whm.example.com"
    assert normalize_and_validate_host("https://whm.example.com:2087/") == "whm.example.com"
    assert normalize_and_validate_host("192.0.2.10") == "192.0.2.10"

    for bad in ("", "example.com; rm -rf /", "host$(id)", "evil.com/path", "host name"):
        with pytest.raises(ValidationError):
            normalize_and_validate_host(bad)


def test_identifiers_reject_traversal_and_shell_injection() -> None:
    assert validate_cpanel_username("SiteUser_1") == "siteuser_1"
    assert validate_domain_name("Sub.Example-Site.com") == "sub.example-site.com"
    assert validate_database_name("user1_wp_db-01") == "user1_wp_db-01"
    assert validate_port(2087) == 2087

    for bad_user in ("../root", "user;id", "user/name", ""):
        with pytest.raises(ValidationError):
            validate_cpanel_username(bad_user)

    for bad_domain in ("../etc", "example.com/a", "bad domain.com", ""):
        with pytest.raises(ValidationError):
            validate_domain_name(bad_domain)

    for bad_db in ("db; DROP TABLE x", "../mysql", "db name", "`whoami`", ""):
        with pytest.raises(ValidationError):
            validate_database_name(bad_db)

    for bad_port in (0, 70000, -1):
        with pytest.raises(ValidationError):
            validate_port(bad_port)


def test_temp_archive_validation_prevents_deleting_real_files() -> None:
    valid = "whmbkp_tmp_20261211_130000_a1b2c3d4.zip"
    assert validate_temp_archive_filename(valid) == valid

    for dangerous in ("public_html", "public_html.zip", "../whmbkp_tmp_12345678.zip", "index.php", ".htaccess"):
        with pytest.raises(ValidationError):
            validate_temp_archive_filename(dangerous)


def test_path_traversal_guard(tmp_path: Path) -> None:
    inside = ensure_within_directory(tmp_path, tmp_path / "example.com" / "2026-12-11_13-00")
    assert str(inside).startswith(str(tmp_path.resolve()))

    with pytest.raises(ValidationError):
        ensure_within_directory(tmp_path, tmp_path / ".." / "escape.txt")


def test_zip_integrity_verification(tmp_path: Path) -> None:
    good_zip = tmp_path / "public_html.zip"
    with zipfile.ZipFile(good_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("public_html/index.php", "<?php echo 'ok';")
        zf.writestr("public_html/.htaccess", "RewriteEngine On\n")

    members, total = verify_zip_archive(good_zip)
    assert members == 2
    assert total > 0

    # HTML error response masquerading as zip
    html_zip = tmp_path / "bad.zip"
    html_zip.write_text("<!DOCTYPE html><html><body>Login Required</body></html>", encoding="utf-8")
    with pytest.raises(IntegrityVerificationError):
        verify_zip_archive(html_zip)

    # Zip-slip archive entry
    slip_zip = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr("../../evil.sh", "echo pwned")
    with pytest.raises(IntegrityVerificationError):
        verify_zip_archive(slip_zip)


def test_sql_dump_verification(tmp_path: Path) -> None:
    good_sql = tmp_path / "wp.sql"
    good_sql.write_text(
        "-- MySQL dump 10.13\n"
        "-- Host: localhost    Database: wp\n"
        "CREATE TABLE `wp_options` (`id` int);\n"
        "INSERT INTO `wp_options` VALUES (1);\n"
        "-- Dump completed on 2026-12-11 13:00:00\n",
        encoding="utf-8",
    )
    assert verify_sql_dump(good_sql) > 0

    # Empty file rejected
    empty_sql = tmp_path / "empty.sql"
    empty_sql.write_bytes(b"")
    with pytest.raises(IntegrityVerificationError):
        verify_sql_dump(empty_sql)

    # HTML login page rejected
    html_sql = tmp_path / "login.sql"
    html_sql.write_text("<html><head><title>cPanel Login</title></head></html>", encoding="utf-8")
    with pytest.raises(IntegrityVerificationError):
        verify_sql_dump(html_sql)

    # Un-decompressed gzip rejected
    gz_sql = tmp_path / "still_gz.sql"
    gz_sql.write_bytes(gzip.compress(b"-- MySQL dump\nSELECT 1;\n"))
    with pytest.raises(IntegrityVerificationError):
        verify_sql_dump(gz_sql)

    # mysqldump runtime error rejected
    err_sql = tmp_path / "err.sql"
    err_sql.write_text("mysqldump: Got error: 1044: Access denied for user\n", encoding="utf-8")
    with pytest.raises(IntegrityVerificationError):
        verify_sql_dump(err_sql)


def test_log_redaction_strips_tokens_and_sessions() -> None:
    secret = "SUPER_SECRET_WHM_TOKEN_987654321"
    register_secret_for_redaction(secret)
    sample = (
        f"Authorization: whm root:{secret} "
        "GET https://srv.example.com:2083/cpsess1234567890/download?token=ABCDEF12345&password=MyPassword!"
    )
    cleaned = redact_secrets(sample)
    assert secret not in cleaned
    assert "cpsess1234567890" not in cleaned
    assert "ABCDEF12345" not in cleaned
    assert "MyPassword!" not in cleaned
    assert "***REDACTED***" in cleaned


def test_parse_disk_usage_mb() -> None:
    assert parse_disk_usage_mb("256M") == 256.0
    assert parse_disk_usage_mb("2G") == 2048.0
    assert round(parse_disk_usage_mb("512K"), 2) == 0.5
    assert parse_disk_usage_mb("unlimited") == 0.0


def test_full_backup_filename_validation() -> None:
    from app.security.validators import validate_full_backup_filename

    valid = "backup-12.11.2026_13-00-45_siteuser.tar.gz"
    assert validate_full_backup_filename(valid, "siteuser") == valid

    for bad in (
        "backup-12.11.2026_13-00-45_otheruser.tar.gz",
        "../backup-12.11.2026_13-00-45_siteuser.tar.gz",
        "public_html.zip",
        "whmbkp_tmp_20261211_130000_a1b2c3d4.zip",
        "backup-siteuser.tar.gz",
    ):
        with pytest.raises(ValidationError):
            validate_full_backup_filename(bad, "siteuser")


def test_tar_gz_integrity_verification_does_not_modify_archive(tmp_path: Path) -> None:
    import io
    import tarfile

    from app.security.validators import compute_file_sha256, verify_tar_gz_archive

    archive = tmp_path / "backup-12.11.2026_13-00-00_demo.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        payload = b"<?php echo 'ok'; ?>"
        info = tarfile.TarInfo("backup-12.11.2026_13-00-00_demo/homedir/public_html/index.php")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))

    before_hash = compute_file_sha256(archive)
    members, total = verify_tar_gz_archive(archive)
    after_hash = compute_file_sha256(archive)
    assert members == 1
    assert total == len(payload)
    assert before_hash == after_hash

    # Truncated / corrupt gzip rejected
    corrupt = tmp_path / "corrupt.tar.gz"
    raw = archive.read_bytes()
    corrupt.write_bytes(raw[: len(raw) // 2])
    with pytest.raises(IntegrityVerificationError):
        verify_tar_gz_archive(corrupt, expected_min_bytes=10)

    # HTML error page rejected
    html_fake = tmp_path / "fake.tar.gz"
    html_fake.write_text("<!DOCTYPE html><html><body>Access Denied</body></html>" * 4, encoding="utf-8")
    with pytest.raises(IntegrityVerificationError):
        verify_tar_gz_archive(html_fake)


def test_gzip_sql_dump_verification(tmp_path: Path) -> None:
    from app.security.validators import verify_gzip_sql_dump

    valid_gz = tmp_path / "app.sql.gz"
    valid_gz.write_bytes(gzip.compress(b"-- MySQL dump 10.13\nCREATE TABLE t (id INT);\n-- Dump completed\n"))
    assert verify_gzip_sql_dump(valid_gz) > 0

    # Gzipped HTML page must be rejected
    html_gz = tmp_path / "html.sql.gz"
    html_gz.write_bytes(gzip.compress(b"<!DOCTYPE html><html><body>Login</body></html>"))
    with pytest.raises(IntegrityVerificationError):
        verify_gzip_sql_dump(html_gz)

    # Corrupt gzip must be rejected
    bad_gz = tmp_path / "bad.sql.gz"
    bad_gz.write_bytes(b"\x1f\x8b\x08\x00corrupt_payload")
    with pytest.raises(IntegrityVerificationError):
        verify_gzip_sql_dump(bad_gz)


def test_sha256_checksums_write_verify_and_tamper_detection(tmp_path: Path) -> None:
    from app.security.validators import verify_checksums_file, write_checksums_file

    f1 = tmp_path / "public_html.zip"
    f1.write_bytes(b"zip-bytes-123")
    sql_dir = tmp_path / "sql"
    sql_dir.mkdir()
    f2 = sql_dir / "wp.sql"
    f2.write_text("-- MySQL dump\nSELECT 1;\n", encoding="utf-8")

    cs_path, entries = write_checksums_file(tmp_path, [f1, f2])
    assert cs_path.is_file()
    assert len(entries) == 2

    ok, issues = verify_checksums_file(tmp_path)
    assert ok is True
    assert issues == []

    # Tamper 1 byte -> must fail verification
    f1.write_bytes(b"zip-bytes-124")
    ok_after, issues_after = verify_checksums_file(tmp_path)
    assert ok_after is False
    assert any("public_html.zip" in msg for msg in issues_after)

    # Path traversal line inside checksums.sha256 must be rejected
    cs_path.write_text(f"{'a' * 64}  ../outside.txt\n", encoding="utf-8")
    ok_trav, issues_trav = verify_checksums_file(tmp_path)
    assert ok_trav is False
    assert issues_trav

