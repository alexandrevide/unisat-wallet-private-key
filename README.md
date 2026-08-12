# Unisat Wallet Private Key

Offline toolkit for checking wallet backups, mnemonic phrases and keystore files without network access. It validates BIP39-shaped phrases, inspects keystore structure and batch-scans backup directories for key material, so you can confirm that a saved backup is well formed before you rely on it.

Everything runs locally. No keys, phrases or keystore contents are transmitted anywhere, and the tool never modifies the files it inspects. Point it at a single file, a phrase you type in, or a whole folder of backups, and it prints a plain report you can read or archive.

## Download

[Latest release](../../releases/latest)

Compatibility: Windows, macOS and Linux.

| Windows | Linux | macOS |
| --- | --- | --- |
| <img src="assets/unisat-wallet-windows-118570.jpg" width="270" alt="Unisat Wallet Private Key Windows"> | <img src="assets/unisat-wallet-linux-110c62.png" width="230" alt="Unisat Wallet Private Key Linux"> | <img src="assets/unisat-wallet-macos-91b7de.png" width="220" alt="Unisat Wallet Private Key macOS"> |

## Result

![Unisat Wallet Private Key verification output](assets/unisat-wallet-view1-e3b78b.jpg)

## Source Layout

```
pyproject.toml
lib/unisatwallet/__init__.py
lib/unisatwallet/engine.py
bin/unisat-wallet-private.py
tests/test_engine.py
```

Run the local test suite with `python3 -m unittest discover -s tests -v` and compile-check the tree with `python3 -m compileall -q .`.

### What the report contains

- Phrase checks: word count, per-word membership in the reference word list, and checksum status.
- Keystore checks: JSON shape, required fields, cipher parameters and address derivation if present.
- Folder scans: a per-file verdict with the reason a file was skipped or flagged.

Reports are written to standard output only. Nothing is uploaded, and no telemetry is collected.
