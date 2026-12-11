# Roadmap

This document outlines the planned releases and strict engineering guardrails for **HostArk**.

---

## `v1.0.0` — Initial Open-Source Release (Current)

Reliable, clean, auditable, and distributable desktop backup manager:

- Website Backup mode (default): `public_html` (`public_html.zip`) + individual MySQL/MariaDB dumps (`.sql`)
- Optional SQL gzip compression (`.sql.gz`, disabled by default)
- Optional Full cPanel Account Backup mode (`.tar.gz`, Root & Reseller UAPI `Backup::fullbackup_to_homedir`, strictly sequential, server/quota/local disk space checks, post-verification cleanup, sensitive data warnings, safe manual restore guide)
- Official WHM API 1 + cPanel UAPI / SSO + optional authorized SSH transport
- SHA-256 checksums (`checksums.sha256`), JSON manifest (`backup_manifest.json`), and bilingual safe restore guide (`RESTORE.txt`)
- TR / EN live language switcher
- Default concurrency `1` + firewall-friendly inter-site cool-down delay
- GitHub Actions CI (`pytest`, `ruff`, `bandit`, `pip-audit`) and separate Windows `.exe` / macOS `.app` packaging checks
- Complete English & Turkish documentation, Security Policy, Changelog, and Contributing Guide

---

## `v1.1.0` — Automation Update (Planned)

Unattended backup workflows:

- Scheduled backups (OS task scheduler / cron integration)
- Headless CLI mode for server/script automation
- Optional Telegram / Discord notifications
- Local retention policy
- CSV / HTML backup reports

---

## `v1.2.0` — Performance & Scope Control Update (Planned)

More efficient resource and multi-domain management:

- Bandwidth throttling / rate limit controls
- Optional exclude rules (e.g., cache/temp patterns)
- Addon domain & subdomain document-root discovery support

---

## `v1.3.0` — Cloud & Security Update (Planned)

Off-site replication and client-side encryption:

- Remote sync destinations: Amazon S3, Cloudflare R2, Backblaze B2, Google Drive, and NAS (SFTP/SMB)
- Client-side backup encryption using standard AES-256-GCM

---

## Non-Negotiable Engineering Guardrails

1. **Retention Policy:** Automatic deletion must be **OFF by default**. Old backups must never be pruned before a new backup completes and passes verification, and cleanup must only ever touch local backups created by this application.
2. **Scheduler:** Must be able to run when the desktop GUI is closed, while clearly documenting that backups cannot run if the host machine is powered off and that OS Credential Manager / Keychain access depends on the executing user session.
3. **Encryption:** Never invent custom cryptographic primitives. Use verified, audited algorithms (AES-256-GCM) via trusted libraries (`cryptography`).
4. **Checksum Semantics:** SHA-256 verifies post-download integrity against corruption or tampering, but does **not** by itself prove that a backup is complete or restorable.
5. **Notifications & Cloud Destinations:** Customer data and backup metadata must never be sent to third-party services without explicit user opt-in and organizational approval.
6. **Exclude Rules:** Must be **OFF by default** so no site files are silently skipped unless the user explicitly configures exclusions.
