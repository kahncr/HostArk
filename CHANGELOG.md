# Changelog

All notable changes to **HostArk** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-11

### Added
- **Website Backup Mode (Default):** Strictly scoped backups of `public_html` (including hidden files) into `public_html.zip` and individual MySQL/MariaDB database exports into `sql/<db>.sql`.
- **Optional SQL Compression (`.sql.gz`):** Opt-in gzip compression for verified SQL dumps (disabled by default, verified before atomic promotion).
- **Optional Full cPanel Account Backup Mode (`.tar.gz`):**
  - Uses official cPanel UAPI `Backup::fullbackup_to_homedir` and `Backup::list_backups` (compatible with Root and authorized Reseller accounts).
  - Enforces strict sequential execution (`concurrency = 1`).
  - Performs pre-flight checks on server partition disk space (`WHM getdiskusage`), cPanel account quota (`Quota::get_quota_info`), and local free disk space (re-checked against exact archive size before download).
  - Waits strictly for server-side archive creation and size stabilization before starting download.
  - Downloads `.tar.gz` archives unmodified, verifies full gzip CRC32 + tar member structure, and removes **only** the app-created temporary archive after successful download and verification.
  - Displays clear sensitive-data warnings (emails, FTP, DNS, SSL, logs, full homedir included) in the UI, confirmation dialog, manifest, and restore guide.
- **SHA-256 Checksums, Manifest & Safe Restore Guide:**
  - Automatically generates `checksums.sha256`, `backup_manifest.json`, and bilingual `RESTORE.txt` (manual/guided restore only; no automatic restore) for every verified backup.
  - Explicitly documents that passing SHA-256 alone does not guarantee restorability.
- **TR / EN Bilingual Interface:** Live Turkish and English language switching persisted in SQLite across main window, server settings dialog, and history dialog.
- **Official WHM API 1 + cPanel UAPI / SSO & Optional Authorized SSH:**
  - Auto-detects Root vs Reseller ACLs (`myprivs`, including WHM 134 `data.privileges` schema).
  - Enforces strict TLS verification (never disabled) and OS keyring secret storage (`keyring`).
  - Thread-safe queue-backed background workers (`threading.Thread` + `queue.Queue` + zero-arg Qt wake signal) for rock-solid Windows & macOS UI stability.
- **Firewall-Safe Defaults:** Default concurrency set to `1` and inter-site cool-down delay set to `2 s`.
- **CI/CD & Open-Source Governance:**
  - GitHub Actions CI running `pytest`, `ruff`, `bandit`, `pip-audit`, and separate Windows `.exe` / macOS `.app` packaging verification.
  - Tag-triggered GitHub Release workflow generating `SHA256SUMS.txt`.
  - Complete documentation (`README.md`, `README.tr.md`, `SECURITY.md`, `ROADMAP.md`, `CONTRIBUTING.md`, MIT `LICENSE`).

### Security & Reliability
- **Authoritative Full Backup Completion:** Requires verified completion status from official cPanel backup status endpoints (`Backup::list_backups`, `Backups::listfullbackups`, `BackupInfo::progress`, `BackupInfo::list`) rather than assuming completion from a stable file size alone.
- **Strict Remote Archive Ownership Proof & Trash Safety:** Refuses automatic server-side cleanup unless strict pre-flight/post-download inventory diff, timestamp/PID ownership, and exact size/mtime verification all match; blocks `Trash::remove` if a same-named file already exists in `.trash/`.
- **SSO Origin Validation & Secret Redaction:** Enforces `https://` same-origin/port validation with manual redirect checks on cPanel SSO sessions (`follow_redirects=False`), redacts `session=` / `security_token=` URL parameters, masks secrets inside logged exception tracebacks, and redacts manifest warnings.
- **Archive & SQL Integrity Hardening:** Single-pass `.tar.gz` CRC32/member verification with TAR-slip and Windows drive-letter path-traversal checks, truncated SQL/`.sql.gz` dump detection (`-- Dump completed` footer check + `--comments`), atomic symlink-safe local backup directory creation, and automatic cleanup (or `INCOMPLETE_BACKUP.txt` marking) on mid-site failure.
- **SSH & Local Environment Hardening:** Concurrent `stderr` draining with cancellation support in SSH dumps/compression, non-dereferencing symlink archival in Python ZIP fallback, POSIX `0700`/`0600` permissions on app data/history DB/`known_hosts`/`crash.log`, `92%` server partition threshold, immediate failure on permanent local `OSError` conditions, and SHA-pinned least-privilege GitHub Actions workflows.
