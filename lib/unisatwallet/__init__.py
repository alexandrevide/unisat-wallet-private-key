"""Offline validation helpers for wallet backups and key material."""

from .engine import (
    BackupReport,
    EntryResult,
    KeystoreError,
    MnemonicError,
    check_mnemonic,
    inspect_keystore,
    normalize_mnemonic,
    scan_backup,
)

__all__ = [
    "BackupReport",
    "EntryResult",
    "KeystoreError",
    "MnemonicError",
    "check_mnemonic",
    "inspect_keystore",
    "normalize_mnemonic",
    "scan_backup",
]

__version__ = "1.0.0"
