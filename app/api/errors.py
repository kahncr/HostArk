"""Structured domain exceptions for API, SSH, security, and verification errors."""

from __future__ import annotations


class BackupManagerError(Exception):
    """Base application exception."""


class ValidationError(BackupManagerError):
    """Raised when user input, remote path, or identifier fails security validation."""


class CredentialStorageError(BackupManagerError):
    """Raised when the OS secure credential store cannot be accessed."""


class WHMError(BackupManagerError):
    """Base WHM / cPanel API error."""


class WHMAuthenticationError(WHMError):
    """Invalid API token, expired token, or authentication failure."""


class WHMPermissionError(WHMError):
    """Authenticated user lacks required WHM ACL or cPanel privilege."""


class WHMTLSVerificationError(WHMError):
    """SSL/TLS certificate verification failed (never bypassed)."""


class WHMConnectionError(WHMError):
    """Transient network/connection/timeout error communicating with WHM/cPanel."""


class SSHTransportError(BackupManagerError):
    """Authorized SSH/SFTP operation failed."""


class IntegrityVerificationError(BackupManagerError):
    """Downloaded ZIP archive or SQL dump failed integrity verification."""


class BackupCancelledError(BackupManagerError):
    """Backup operation was safely stopped by user request."""
