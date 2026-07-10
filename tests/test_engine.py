import json
import sys
import tempfile
import unittest
from pathlib import Path

LIB_DIR = Path(__file__).resolve().parent.parent / "lib"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from unisatwallet.engine import (  # noqa: E402
    KeystoreError,
    MnemonicError,
    check_mnemonic,
    inspect_keystore,
    scan_backup,
)

SAMPLE_WORDS = [
    "abandon", "ability", "able", "about", "above", "absent",
    "absorb", "abstract", "absurd", "abuse", "access", "accident",
]


def sample_keystore() -> dict:
    return {
        "version": 3,
        "address": "sample-address",
        "crypto": {
