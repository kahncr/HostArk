<p align="center">
  <img src="app/ui/assets/hostark.png" alt="HostArk Logo" width="84" />
</p>

<h1 align="center">HostArk</h1>

<p align="center">
  A cross-platform open-source desktop application (Python 3 + PySide6) for securely backing up multiple cPanel websites and accounts from WHM without logging into each cPanel account manually.
</p>

<p align="center">
  <a href="https://github.com/kahncr/HostArk/releases">Releases</a> ·
  <a href="README.tr.md">Türkçe Dokümantasyon</a> ·
  <a href="SECURITY.md">Security Policy</a> ·
  <a href="ROADMAP.md">Roadmap</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

<p align="center">
  <img src="docs/screenshot-en.png" alt="HostArk Desktop Console" width="100%" />
</p>

---

## Key Features (`v1.0.0`)

- **Two Explicit Backup Modes**
  - **Website Backup (Default):** Backs up **only** `public_html` (including hidden files such as `.htaccess`) as `public_html.zip` and each MySQL/MariaDB database individually as `.sql` (or optional `.sql.gz`, **disabled by default**). Never includes emails, DNS, SSL certificates, FTP accounts, logs, or files outside `public_html`.
  - **Full cPanel Account Backup (Optional):** Uses cPanel's official UAPI `Backup::fullbackup_to_homedir` mechanism (compatible with **Root** and authorized **Reseller** accounts) to generate and download the unmodified `.tar.gz` cpmove archive. Always runs **strictly sequentially (`concurrency = 1`)**, checks server disk space, user quota, and local disk space before starting, waits strictly until server-side archive creation finishes, verifies `.tar.gz` integrity + SHA-256, and removes **only** the app-created remote archive after successful download and verification.
- **Official WHM API 1 + cPanel UAPI / SSO Architecture:** Supports both **Root** and **Reseller** accounts with automatic ACL detection (`myprivs`) and lists only accounts the authenticated WHM user is authorized to access.
- **Optional Authorized SSH Transport:** Available for Website Backup when root/authorized SSH is configured, with strict host key verification (`RejectPolicy`).
- **SHA-256 Checksums, Manifest & Safe Restore Guide:** Every completed, verified backup generates:
  - `checksums.sha256` (`sha256sum` / `shasum -a 256` compatible)
  - `backup_manifest.json` (metadata, file sizes, SHA-256 digests, zero secrets)
  - `RESTORE.txt` (bilingual EN/TR manual restore & verification guide — **no automatic restore**)
- **Bilingual UI (TR / EN):** Live Turkish / English language switcher persisted in SQLite.
- **Firewall & Rate-Limit Friendly Defaults:** Default concurrency is `1` (configurable `1–8` in Website mode, locked to `1` in Full Account mode) with configurable inter-site cool-down delay (default `2 s`).
- **Non-Blocking Dark Desktop UI:** Queue-backed background worker threads keep the interface responsive during large downloads, with live monospace color-coded logs, per-site progress bars, speed, ETA, search/filter, and SQLite backup history.

> **Important Note on SHA-256 Verification:** Passing SHA-256 verification confirms that backup files were not corrupted or altered after download. A valid checksum alone does **not** prove that a backup is complete or restorable. Always test restores periodically in a staging environment.

> **Sensitive Data Notice (Full Account Backup Mode):** Optional Full Account Backup archives include email accounts/messages, FTP accounts, DNS zones, SSL certificates/private keys, cron jobs, logs, and all home directory files. Store and handle `.tar.gz` archives securely.

---

## Backup Directory Layout

Old backups are never overwritten; timestamps are generated automatically with collision protection.

### Website Backup (Default)

```text
Backups/
├── example.com/
│   └── 2026-12-11_13-00/
│       ├── public_html.zip
│       ├── sql/
│       │   ├── wordpress.sql          # or .sql.gz when optional SQL compression is enabled
│       │   └── database2.sql
│       ├── checksums.sha256
│       ├── backup_manifest.json
│       └── RESTORE.txt
```

### Full Account Backup (Optional)

```text
Backups/
└── example.com/
    └── 2026-12-11_13-00/
        ├── backup-12.11.2026_13-00-00_example.tar.gz
        ├── checksums.sha256
        ├── backup_manifest.json
        └── RESTORE.txt
```

---

## Official WHM & cPanel API Compatibility

| Operation | API Layer | Function | Root | Reseller Requirements |
| --- | --- | --- | --- | --- |
| Privilege detection | WHM API 1 | `myprivs`, `version`, `gethostname` | Yes | `basic-whm-functions` |
| List accessible accounts | WHM API 1 | `listaccts` | Yes | `list-accts` |
| Server partition disk check | WHM API 1 | `getdiskusage` | Yes | Root-only on most WHM versions (warns gracefully if restricted for Reseller) |
| List MySQL databases | cPanel UAPI | `Mysql::list_databases` | Yes | `cpanel-api` (fallback: `list_mysql_databases_and_users`) |
| Inspect / compress `public_html` | UAPI / API 2 | `Fileman::list_files`, `Fileman::get_file_information`, `Fileman::fileop` (`compress`/`unlink`) | Yes | `cpanel-api` |
| Check `backup` feature & user quota | cPanel UAPI | `Features::has_feature`, `Quota::get_quota_info` | Yes | `cpanel-api` |
| Full cPanel account backup | cPanel UAPI | `Backup::fullbackup_to_homedir`, `Backup::list_backups` (`BackupInfo::progress` / API 2 fallback) | Yes | `cpanel-api` + account `backup` feature enabled |
| Stream files & SQL dumps | WHM + SSO | `create_user_session` (`cpaneld`), `/download`, `/getsqlbackup/<db>.sql.gz` | Yes | `create-user-session` |

> **Full Account Backup Restore Compatibility:** Full cPanel `.tar.gz` archives generated by `Backup::fullbackup_to_homedir` are compatible with WHM's **Transfer or Restore a cPanel Account** interface and `/usr/local/cpanel/scripts/restorepkg`. Restoring a full account backup requires WHM root privileges (or assistance from your hosting provider).

---

## Compatibility & Tested Environments

HostArk keeps a strict boundary between **real-world server verification** and **automated mock test coverage**. Untested WHM/cPanel versions and untested server configurations are never claimed as verified.

### Real-World Tested Environments

| WHM / cPanel Version | Account Type | Connection Method | Verified Backup Mode | Verification Type |
| --- | --- | --- | --- | --- |
| `11.134.x` (`WHM 134`) | `Reseller` | `WHM API 1 + cPanel UAPI / SSO` (`HTTPS`, strict TLS) | `Website Backup` (`public_html` + SQL) | **Real server test** |

### Automated Mock Test Coverage

The following scenarios are tested **only against local HTTP mock servers (`httpx.MockTransport`) and offline stubs** — they are **not** verified against live production servers:

| Scenario / Simulated Version | Simulated Account / Mode | Verification Type | Notes |
| --- | --- | --- | --- |
| `11.124.0.10`, `11.134.0.78`, build-suffix variants | `Reseller` & `Root` (`Website Backup`) | Automated mock test | Verifies version parsing, privilege detection, and backup flow |
| `Unknown` fallback (`404`, HTTP error, timeout, invalid JSON) | `Reseller` (`Website Backup`) | Automated mock test | Verifies safe fallback to `Unknown` without crashing |
| Full cPanel Account Backup (`.tar.gz`) | Mock `Reseller` & `Root` (`cPanel UAPI`) | Automated mock test | Verifies completion polling, ownership check, SHA-256, and cleanup |
| SSH fallback & SQL compression | Local SSH mock / local `.sql.gz` | Automated mock test | Verifies path validation, `.sql.gz` header, and manifest generation |

### Untested Versions & Verification Policy

- **Untested WHM/cPanel versions** (such as `11.110`, `11.118`, `11.120`, `11.126`, or future releases) are **not verified** and are **not claimed as supported** until tested in a real environment.
- **Not tested on a live server:** `Root` WHM accounts, `SSH + WHM API` transport mode, and live `Full Account Backup (.tar.gz)` have only been exercised with mock tests and have not yet been verified on a live hosting server.
- No live server hostnames, IP addresses, customer domains, or credentials are included in documentation or test fixtures.

### Automatic Version Detection & `Unknown` Fallback

- During connection tests, account listing, and backup runs, HostArk automatically queries WHM API 1 (`/json-api/version`) to record the server's WHM/cPanel version.
- The detected version is saved in SQLite backup history (`backup_runs` and `site_backups`), `backup_manifest.json` (`site.whm_cpanel_version`), `RESTORE.txt`, and the Backup History table.
- If version detection fails (network timeout, API error, restricted permissions, or unexpected payload), the application does **not** crash and records `Unknown` instead.

---

## Security Highlights

- **Enforced TLS Verification:** HTTPS certificate verification (`certifi` or custom trusted CA bundle) is strictly enforced and **cannot be disabled**.
- **OS Keyring Storage:** WHM API tokens and optional SSH credentials are stored in Windows Credential Manager, macOS Keychain, or Linux Secret Service — never in SQLite, JSON manifests, or plain-text files.
- **Secret Redaction:** API tokens, `cpsess` session tokens, one-time SSO `session=` tokens, and credentials are scrubbed from UI logs, tracebacks, manifests, and log files.
- **Strict Validation & Safe Cleanup:** Allowlist validators protect against command injection and path traversal. Temporary remote archives are validated against strict filename patterns (`whmbkp_tmp_*.zip` or newly created `backup-*_<user>.tar.gz` diffed and verified against pre-existing files) and original site data is never modified or deleted.

See [SECURITY.md](SECURITY.md) for the full threat model and responsible disclosure process.

---

## Installation & Running

### Requirements

- Python `3.10+` (tested with `3.12`)
- Windows 10/11, macOS 13+, or Linux desktop

### Windows (PowerShell)

```powershell
git clone https://github.com/kahncr/HostArk.git
cd HostArk
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

#### Build Windows Standalone Package (`.exe`)

```powershell
.\.venv\Scripts\pip.exe install -r requirements-dev.txt
.\.venv\Scripts\pyinstaller.exe --noconfirm --clean build\hostark.spec
# Output: dist\HostArk\HostArk.exe
```

> **Unsigned Binary Note (Windows):** Community/CI-built `.exe` binaries are currently unsigned (no Authenticode certificate), so Windows SmartScreen may display an unknown-publisher prompt. Verify release archive checksums against `SHA256SUMS.txt` or run from source.

### macOS / Linux

```bash
git clone https://github.com/kahncr/HostArk.git
cd HostArk
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
python main.py
```

#### Build macOS Application Bundle (`.app`)

```bash
pip install -r requirements-dev.txt
pyinstaller --noconfirm --clean build/hostark.spec
# Output: dist/HostArk.app
```

> **Unsigned Bundle Note (macOS):** Community/CI-built `.app` bundles are unsigned (not notarized with an Apple Developer ID), so macOS Gatekeeper warns on first launch. Verify checksums against `SHA256SUMS.txt`, then open via **System Settings → Privacy & Security → Open Anyway**, or run `xattr -dr com.apple.quarantine HostArk.app` once.

---

## Testing & Quality Checks

Automated tests use local mock transports and **never** connect to real production servers.

```bash
QT_QPA_PLATFORM=offscreen pytest -v
ruff check app main.py tests
bandit -c pyproject.toml -r app main.py -ll
pip-audit -r requirements.txt
pip-audit -r requirements-dev.txt
```

---

## License

MIT License — see [LICENSE](LICENSE).
