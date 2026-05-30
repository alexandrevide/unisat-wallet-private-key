#!/usr/bin/env python3
"""Command line entry point for the offline wallet recovery toolkit."""

import sys
from pathlib import Path

LIB_DIR = Path(__file__).resolve().parent.parent / "lib"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from unisatwallet.engine import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
