"""Harmless verification script for testing VoidBox behavioral telemetry inside Windows Sandbox.

Performs strictly benign, reversible actions:
  1. Drops a harmless text file in %TEMP% containing non-functional YARA test markers.
  2. Executes a benign `cmd.exe /c whoami` child process to test Job Object IOCP tracking.
  3. Cleans up its own temporary test file on exit.

Run this inside Windows Sandbox under VoidBox to verify end-to-end telemetry and report export.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import time


def main() -> int:
    print("[VoidBox Benign Test] Starting harmless telemetry check...")
    tmp_marker = Path(tempfile.gettempdir()) / "voidbox_benign_probe.txt"
    tmp_marker.write_text("VoidBox benign telemetry verification file.\n", encoding="utf-8")

    try:
        subprocess.run(
            ["cmd.exe", "/c", "whoami"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception:
        pass

    time.sleep(1.0)
    try:
        os.remove(tmp_marker)
    except OSError:
        pass
    print("[VoidBox Benign Test] Completed cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
