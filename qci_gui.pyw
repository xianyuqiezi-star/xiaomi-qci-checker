#!/usr/bin/env python3
"""Double-click launcher on Windows (runs qci_gui.py with pythonw, no black console)."""

from qci_gui import main

if __name__ == "__main__":
    raise SystemExit(main())
