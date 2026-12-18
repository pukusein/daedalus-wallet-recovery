#!/usr/bin/env python3
"""Command line entry point for the Daedalus wallet vault recovery tool.

Run directly from a source checkout without installing the package:

    python3 bin/daedalus-wallet-recovery.py inspect vault.json
"""

from __future__ import annotations

import sys
from pathlib import Path

LIB_DIR = Path(__file__).resolve().parent.parent / "lib"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from daedaluswallet.engine import run  # noqa: E402


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()
