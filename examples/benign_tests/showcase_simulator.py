"""Harmless, self-cleaning behavioral demo simulator for VoidBox screenshots & testing.

Performs ONLY safe, reversible local actions (zero real persistence, zero external network):
  1. Spawns a benign `cmd.exe /c echo` child process (populates Process Tree & Behavior Map).
  2. Writes an inert, comment-only `.ps1` marker file into `%TEMP%` (never executed) to
     exercise Dropped-File Quarantine and built-in YARA signature matching.
  3. If VoidBox's local FakeNet decoy (`HTTP_PROXY=http://127.0.0.1:<port>`) is enabled,
     sends one harmless loopback request to exercise FakeNet interception (`[FAKE NET: FOOLED]`).
  4. Deletes its own temporary marker file before exiting.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.request


def main() -> int:
    print("[VoidBox Demo Simulator] Starting harmless showcase run...")

    # 1. Benign child process for Process Tree / Behavior Map
    try:
        subprocess.run(
            ["cmd.exe", "/c", "echo", "VoidBox benign showcase child"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception:
        pass

    # 2. Inert comment-only script dropped into %TEMP% (never executed)
    #    Triggers dropped-script alert, Quarantine (.quarantine + infected ZIP), and YARA match.
    demo_drop = Path(tempfile.gettempdir()) / "voidbox_demo_drop.ps1"
    demo_drop.write_text(
        "# VoidBox harmless YARA & Quarantine test marker (inert comments only)\n"
        "# Non-functional signature test tokens: Invoke-Expression DownloadString( FromBase64String\n",
        encoding="utf-8",
    )

    # 3. Strictly loopback-only FakeNet test (ONLY runs when VoidBox FakeNet is active on 127.0.0.1)
    proxy_url = os.environ.get("HTTP_PROXY", "").strip()
    if proxy_url.startswith("http://127.0.0.1:"):
        try:
            req = urllib.request.Request(
                f"{proxy_url.rstrip('/')}/demo/beacon",
                headers={"Host": "demo-c2.example", "User-Agent": "VoidBox-DemoProbe/1.5"},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                resp.read(256)
        except Exception:
            pass

    # Allow FileMonitor / YARA / Quarantine worker threads to capture before self-cleanup
    time.sleep(1.5)
    try:
        demo_drop.unlink(missing_ok=True)
    except OSError:
        pass

    print("[VoidBox Demo Simulator] Finished cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
