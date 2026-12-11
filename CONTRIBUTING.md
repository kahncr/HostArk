# Contributing to HostArk

Thank you for considering contributing! Please follow these guidelines to keep the codebase secure, reliable, and maintainable.

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows PowerShell: .\.venv\Scripts\python.exe -m pip ...
pip install --upgrade pip
pip install -r requirements.txt -r requirements-dev.txt
```

## Running Tests & Quality Gates

All pull requests must pass the full verification suite locally and in GitHub Actions:

```bash
# Unit & UI smoke tests (headless Qt)
QT_QPA_PLATFORM=offscreen pytest -v

# Linting & formatting checks
ruff check app main.py tests

# Static security analysis
bandit -c pyproject.toml -r app main.py -ll

# Dependency vulnerability scan
pip-audit -r requirements.txt
pip-audit -r requirements-dev.txt
```

## Engineering & Security Standards

1. **Never Disable TLS Verification:** All WHM/cPanel HTTPS requests must enforce TLS certificate and hostname verification.
2. **Never Commit Real Credentials or Personal Server Data:** Do not include real hostnames, reseller usernames, API tokens, SSH keys, `.db` files, or backup archives in code, tests, logs, or screenshots.
3. **Never Run Automated Tests Against Production Servers:** Use mock `httpx.MockTransport` handlers and temporary directories (`tmp_path`) in `tests/`.
4. **Preserve Official API Compatibility:** Only use documented WHM API 1 / cPanel UAPI / cPanel API 2 endpoints, and test both Root and Reseller privilege paths.
5. **Safe Non-Destructive Defaults:**
   - Default backup mode must remain **Website Backup** (`public_html` + MySQL).
   - Default concurrency must remain `1`.
   - Optional `.sql.gz` compression must remain **OFF** by default.
   - Full Account Backup must remain strictly sequential (`concurrency = 1`) and only delete app-created remote archives **after** successful download and verification.
6. **UI Consistency:** Keep the dark desktop interface clean, flat, and compact without unnecessary animations, heavy gradients, or bloated card layouts.
7. **Localization:** Add matching Turkish (`tr`) and English (`en`) strings in `app/i18n.py` for any user-facing UI text.

## Pull Request Checklist

- [ ] New or changed behavior is covered by automated tests in `tests/`.
- [ ] `pytest`, `ruff check`, `bandit`, and `pip-audit` pass cleanly.
- [ ] Both `tr` and `en` translations are updated if UI text changed.
- [ ] `CHANGELOG.md` and relevant documentation are updated.
- [ ] No sensitive data, real hostnames, or runtime artifacts are present in `git diff`.
