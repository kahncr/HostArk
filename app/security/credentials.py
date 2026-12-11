"""OS-native secure credential store wrapper using `keyring`.

Stores WHM API tokens and optional SSH passwords/passphrases in:
- Windows Credential Locker (Windows)
- macOS Keychain (macOS)
- SecretService / KWallet (Linux)
"""

from __future__ import annotations

import logging

import keyring
from keyring.errors import KeyringError, PasswordDeleteError

from app.api.errors import CredentialStorageError
from app.config import KEYRING_SERVICE_NAME
from app.security.logging_utils import register_secret_for_redaction

logger = logging.getLogger("whm_backup.credentials")


class CredentialStore:
    """Thin, safe wrapper around the OS keyring service."""

    def __init__(self, service_name: str = KEYRING_SERVICE_NAME) -> None:
        self.service_name = service_name

    def backend_description(self) -> str:
        """Return a human-readable name of the active OS credential backend."""
        try:
            kr = keyring.get_keyring()
            return f"{kr.__class__.__module__}.{kr.__class__.__name__}"
        except Exception:
            return "Bilinmeyen Keyring"

    def set_secret(self, key: str, value: str) -> None:
        """Store a secret in the OS credential vault."""
        if not key:
            raise CredentialStorageError("Kimlik bilgisi anahtarı boş olamaz.")
        cleaned = value.strip()
        register_secret_for_redaction(cleaned)
        try:
            keyring.set_password(self.service_name, key, cleaned)
        except KeyringError as exc:
            raise CredentialStorageError(
                f"İşletim sistemi güvenli kimlik deposuna (keyring) yazılamadı: {exc}"
            ) from exc

    def get_secret(self, key: str) -> str | None:
        """Retrieve a secret from the OS credential vault."""
        if not key:
            return None
        try:
            value = keyring.get_password(self.service_name, key)
            if value:
                register_secret_for_redaction(value)
            return value
        except KeyringError as exc:
            raise CredentialStorageError(
                f"İşletim sistemi güvenli kimlik deposundan (keyring) okunamadı: {exc}"
            ) from exc

    def delete_secret(self, key: str) -> None:
        """Remove a secret from the OS credential vault if it exists."""
        if not key:
            return
        try:
            keyring.delete_password(self.service_name, key)
        except PasswordDeleteError:
            return
        except KeyringError as exc:
            logger.warning("Kimlik bilgisi silinirken keyring uyarısı (%s): %s", key, exc)
