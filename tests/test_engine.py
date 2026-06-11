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
