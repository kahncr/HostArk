# Security Policy

## Security Architecture

HostArk is built around defense-in-depth principles for managing sensitive hosting credentials and backup archives:

1. **Strict TLS Enforcement:** All WHM API (`2087`) and cPanel SSO (`2083`) connections use TLS 1.2+ with strict hostname and certificate verification (`certifi` or a user-provided trusted CA PEM bundle). TLS verification **cannot** be disabled.
2. **OS Credential Storage:** WHM API tokens and optional SSH passwords/passphrases are stored exclusively in the operating system's credential manager (`Windows Credential Manager`, `macOS Keychain`, or `Linux Secret Service`) via `keyring`. Secrets are never written to SQLite, `backup_manifest.json`, `RESTORE.txt`, or logs.
3. **Automatic Log Redaction:** Registered tokens, `Authorization: whm ...` headers, `cpsess##########` session tokens, and password patterns are redacted before reaching UI logs or log files.
4. **Input Validation & Path Traversal Protection:** Strict allowlist validators guard hostnames, ports, WHM/cPanel usernames, domain names, database names, and remote temporary archive names against command injection and directory traversal. Local writes are verified with `ensure_within_directory()`.
5. **Safe SSH Host Verification:** Optional SSH connections enforce `paramiko.RejectPolicy()` against an application-managed `known_hosts` file with explicit fingerprint confirmation — never blind `AutoAddPolicy`.
6. **Non-Destructive Backup Operations:** Original site files and databases are never modified or deleted. Remote cleanup strictly validates filename allowlists (`whmbkp_tmp_*.zip` in Website mode; app-created `backup-MM.DD.YYYY_HH-mm-ss_<user>.tar.gz` excluded from pre-existing files in Full Account mode). In Full Account mode, remote cleanup runs **only after** successful download and integrity verification.
7. **Archive Integrity & SHA-256 Limitations:**
   - ZIP archives undergo full CRC32 + zip-slip verification (`verify_zip_archive`).
   - `.tar.gz` full backups undergo full gzip CRC32/ISIZE streaming + tar header verification (`verify_tar_gz_archive`) without altering archive bytes.
   - SQL and `.sql.gz` dumps are verified for valid MySQL/MariaDB structure and rejection of HTML/JSON error pages.
   - `checksums.sha256` detects post-download corruption or tampering, **but a passing SHA-256 check alone does NOT guarantee a backup is complete or restorable**. Always validate restores in a staging environment.
8. **Full Account Backup Sensitive Data Warning:** Full Account Backup archives contain emails, FTP accounts, DNS zones, SSL certificates/private keys, cron jobs, and all home directory files. Treat them as highly confidential data and store them with appropriate access control and disk encryption.
9. **No Third-Party Telemetry or Upload:** Neither backup data nor credentials are transmitted to any third-party service.

## Production Server Testing Policy

Do **not** run automated test suites against live production WHM/cPanel servers. All unit and integration tests in `tests/` use isolated local transports.

## Reporting a Vulnerability

If you discover a security vulnerability, please **do not** open a public GitHub issue with exploit details or real credentials. Instead:

- Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the repository's **Security** tab), or
- Contact the repository maintainer privately with reproduction steps, affected versions, and impact details.

We will acknowledge reports promptly and coordinate a fix before public disclosure.
