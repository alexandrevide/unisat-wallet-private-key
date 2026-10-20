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
            "cipher": "aes-128-ctr",
            "cipherparams": {"iv": "ab" * 16},
            "ciphertext": "cd" * 32,
            "kdf": "scrypt",
            "kdfparams": {"n": 8192, "r": 8, "p": 1, "dklen": 32},
            "mac": "ef" * 32,
        },
    }


class MnemonicTests(unittest.TestCase):
    def test_valid_mnemonic_with_wordlist(self) -> None:
        phrase = " ".join(SAMPLE_WORDS)
        info = check_mnemonic(phrase, SAMPLE_WORDS)
        self.assertTrue(info["valid"])
        self.assertEqual(info["words"], 12)
        self.assertEqual(len(info["fingerprint"]), 16)

    def test_rejects_bad_length_and_unknown_word(self) -> None:
        with self.assertRaises(MnemonicError):
            check_mnemonic("abandon ability able")
        with self.assertRaises(MnemonicError):
            check_mnemonic(" ".join(SAMPLE_WORDS[:-1] + ["zebra"]), SAMPLE_WORDS)


class KeystoreTests(unittest.TestCase):
    def test_inspect_keystore_reports_structure(self) -> None:
        info = inspect_keystore(json.dumps(sample_keystore()))
        self.assertEqual(info["version"], 3)
        self.assertEqual(info["kdf"], "scrypt")
        self.assertEqual(info["iv_bytes"], 16)
        self.assertTrue(info["address_present"])

    def test_inspect_keystore_rejects_bad_hex(self) -> None:
        broken = sample_keystore()
        broken["crypto"]["cipherparams"]["iv"] = "zz"
        with self.assertRaises(KeystoreError):
            inspect_keystore(broken)


class ScanTests(unittest.TestCase):
    def test_scan_backup_counts_valid_and_invalid_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "phrase.txt").write_text(" ".join(SAMPLE_WORDS), encoding="utf-8")
            (root / "store.json").write_text(json.dumps(sample_keystore()), encoding="utf-8")
            (root / "broken.json").write_text("{not json", encoding="utf-8")
            (root / "ignored.bin").write_text("data", encoding="utf-8")

            report = scan_backup(root)
            self.assertEqual(report.valid, 2)
            self.assertEqual(report.invalid, 1)
            kinds = sorted(item.kind for item in report.entries)
            self.assertEqual(kinds, ["keystore", "keystore", "mnemonic"])


if __name__ == "__main__":
    unittest.main()
