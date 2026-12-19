"""Offline wallet recovery helpers.

The module validates BIP39-shaped mnemonic phrases, inspects keystore
documents and scans wallet backup directories for key material.  It never
performs network access and never writes to the inspected paths.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

WORD_RE = re.compile(r"^[a-z]+$")
HEX_RE = re.compile(r"^[0-9a-f]+$")
KEY_FILE_SUFFIXES = (".json", ".txt", ".keystore", ".backup")
MAX_SCAN_BYTES = 2_000_000


class MnemonicError(ValueError):
    """Raised when a mnemonic phrase cannot be normalized."""


class KeystoreError(ValueError):
    """Raised when a keystore document is malformed."""


@dataclass(frozen=True)
class EntryResult:
    path: str
    kind: str
    status: str
    detail: str


@dataclass
class BackupReport:
    root: str
    entries: list[EntryResult] = field(default_factory=list)

    @property
    def valid(self) -> int:
        return sum(1 for item in self.entries if item.status == "valid")

    @property
    def invalid(self) -> int:
        return sum(1 for item in self.entries if item.status == "invalid")

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "valid": self.valid,
            "invalid": self.invalid,
            "entries": [item.__dict__ for item in self.entries],
        }


def normalize_mnemonic(phrase: str) -> list[str]:
    """Return lower-cased words from a mnemonic phrase."""
    if not isinstance(phrase, str):
        raise MnemonicError("mnemonic must be a string")
    words = phrase.replace("\n", " ").replace("\t", " ").split()
    if not words:
        raise MnemonicError("mnemonic is empty")
    return [word.lower() for word in words]


def check_mnemonic(phrase: str, wordlist: Iterable[str] | None = None) -> dict:
    """Validate the shape of a mnemonic phrase.

    When ``wordlist`` is supplied every word must appear in it.  Without a
    wordlist only the structural rules are checked so the caller can supply a
    locally stored BIP39 list.
    """
    words = normalize_mnemonic(phrase)
    if len(words) not in (12, 15, 18, 21, 24):
        raise MnemonicError("mnemonic length must be 12, 15, 18, 21 or 24 words")
    for index, word in enumerate(words, start=1):
        if not WORD_RE.match(word):
            raise MnemonicError(f"word {index} contains invalid characters")
    if wordlist is not None:
        allowed = {item.strip().lower() for item in wordlist if item.strip()}
        if not allowed:
            raise MnemonicError("wordlist is empty")
        unknown = sorted({word for word in words if word not in allowed})
        if unknown:
            raise MnemonicError("unknown words: " + ", ".join(unknown))
    joined = " ".join(words)
    return {
        "words": len(words),
        "fingerprint": hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16],
        "valid": True,
    }


def _decode_hex(value: str, field_name: str) -> bytes:
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned or not HEX_RE.match(cleaned) or len(cleaned) % 2:
        raise KeystoreError(f"{field_name} is not valid hex")
    return bytes.fromhex(cleaned)


def inspect_keystore(document: str | dict) -> dict:
    """Inspect a keystore document without decrypting it.

    Returns structural facts about the keystore so an operator can decide
    whether a password recovery attempt is worthwhile.
    """
    if isinstance(document, str):
        try:
            data = json.loads(document)
        except json.JSONDecodeError as exc:
            raise KeystoreError("keystore is not valid json") from exc
    elif isinstance(document, dict):
        data = document
    else:
        raise KeystoreError("keystore must be a json object")

    if not isinstance(data, dict):
        raise KeystoreError("keystore must be a json object")

    version = data.get("version")
    if version not in (1, 3, "1", "3"):
        raise KeystoreError("unsupported keystore version")

    crypto = data.get("crypto") or data.get("Crypto")
    if not isinstance(crypto, dict):
        raise KeystoreError("keystore is missing crypto section")

    cipher = crypto.get("cipher")
    if not isinstance(cipher, str) or not cipher.strip():
        raise KeystoreError("keystore is missing cipher name")

    cipher_params = crypto.get("cipherparams")
    if not isinstance(cipher_params, dict):
        raise KeystoreError("keystore is missing cipher parameters")
    iv = _decode_hex(str(cipher_params.get("iv", "")), "iv")

    ciphertext = _decode_hex(str(crypto.get("ciphertext", "")), "ciphertext")
    kdf = str(crypto.get("kdf", "")).lower()
    if kdf not in ("scrypt", "pbkdf2"):
        raise KeystoreError("unsupported key derivation function")

    kdf_params = crypto.get("kdfparams")
    if not isinstance(kdf_params, dict):
        raise KeystoreError("keystore is missing kdf parameters")
    if kdf == "scrypt":
        for name in ("n", "r", "p", "dklen"):
            if not isinstance(kdf_params.get(name), int):
                raise KeystoreError(f"scrypt parameter {name} is missing")
    else:
        for name in ("c", "dklen"):
            if not isinstance(kdf_params.get(name), int):
                raise KeystoreError(f"pbkdf2 parameter {name} is missing")
        if not kdf_params.get("prf"):
            raise KeystoreError("pbkdf2 parameter prf is missing")

    mac = _decode_hex(str(crypto.get("mac", "")), "mac")
    return {
        "version": int(version),
        "cipher": cipher,
        "kdf": kdf,
        "iv_bytes": len(iv),
        "ciphertext_bytes": len(ciphertext),
        "mac_bytes": len(mac),
        "address_present": isinstance(data.get("address"), str) and bool(data.get("address")),
    }


def _classify_text(text: str) -> tuple[str, str]:
    stripped = text.strip()
    if not stripped:
        return "empty", "invalid"
    if stripped.startswith("{"):
        try:
            info = inspect_keystore(stripped)
        except KeystoreError as exc:
            return "keystore", f"invalid: {exc}"
        return "keystore", f"valid: {info['cipher']} / {info['kdf']}"
    try:
        info = check_mnemonic(stripped)
    except MnemonicError as exc:
        return "mnemonic", f"invalid: {exc}"
    return "mnemonic", f"valid: {info['words']} words"


def scan_backup(root: str | Path) -> BackupReport:
    """Scan a backup directory for mnemonic phrases and keystores."""
    base = Path(root)
    if not base.is_dir():
        raise FileNotFoundError(f"backup directory not found: {base}")
    report = BackupReport(root=str(base))
    for path in sorted(base.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in KEY_FILE_SUFFIXES:
            continue
        if path.stat().st_size > MAX_SCAN_BYTES:
            report.entries.append(EntryResult(str(path), "skipped", "invalid", "file too large"))
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            report.entries.append(EntryResult(str(path), "unreadable", "invalid", str(exc)))
            continue
        kind, detail = _classify_text(text)
        status = "valid" if detail.startswith("valid") else "invalid"
        report.entries.append(EntryResult(str(path), kind, status, detail))
    return report


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="unisat-wallet-private",
        description="Offline validation for wallet phrases, keystores and backups",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check-mnemonic", help="validate a mnemonic phrase")
    check.add_argument("phrase", nargs="+", help="mnemonic words")
    check.add_argument("--wordlist", help="optional wordlist file, one word per line")

    keystore = sub.add_parser("inspect-keystore", help="inspect a keystore json file")
    keystore.add_argument("path", help="path to keystore file")

    scan = sub.add_parser("scan", help="scan a backup directory")
    scan.add_argument("path", help="backup directory")
    scan.add_argument("--json", action="store_true", help="emit json output")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "check-mnemonic":
            wordlist = None
            if args.wordlist:
                wordlist = Path(args.wordlist).read_text(encoding="utf-8").splitlines()
            info = check_mnemonic(" ".join(args.phrase), wordlist)
            print(json.dumps(info, sort_keys=True))
            return 0
        if args.command == "inspect-keystore":
            text = Path(args.path).read_text(encoding="utf-8")
            info = inspect_keystore(text)
            print(json.dumps(info, sort_keys=True))
            return 0
        report = scan_backup(args.path)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
        else:
            print(f"root: {report.root}")
            print(f"valid: {report.valid}  invalid: {report.invalid}")
            for item in report.entries:
                print(f"{item.status:7} {item.kind:9} {item.path} ({item.detail})")
        return 0 if report.invalid == 0 else 1
    except (MnemonicError, KeystoreError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
