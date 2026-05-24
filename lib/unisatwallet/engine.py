"""Offline wallet recovery helpers.

The module validates BIP39-shaped mnemonic phrases, inspects keystore
documents and scans wallet backup directories for key material.  It never
performs network access and never writes to the inspected paths.
"""

