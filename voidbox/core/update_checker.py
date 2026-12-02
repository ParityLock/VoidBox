"""Minimal, read-only GitHub Release update checker for VoidBox.

Checks https://api.github.com/repos/ParityLock/VoidBox/releases/latest using
stdlib urllib.request (zero auto-download or auto-execution). Fails silently
when offline or inside a network-isolated Windows Sandbox.
"""

from __future__ import annotations

import json
import re
from typing import Any
import urllib.error
import urllib.request

DEFAULT_GITHUB_REPO = "ParityLock/VoidBox"
DEFAULT_RELEASES_URL = f"https://github.com/{DEFAULT_GITHUB_REPO}/releases"


def parse_semver(version_str: str) -> tuple[int, int, int]:
    """Parse 'v1.4.2' or '1.5' into a comparable (major, minor, patch) tuple."""
    clean = (version_str or "").strip().lstrip("vV")
    m = re.match(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?", clean)
    if not m:
        return (0, 0, 0)
    return (
        int(m.group(1) or 0),
        int(m.group(2) or 0),
        int(m.group(3) or 0),
    )


def is_newer_version(latest: str, current: str) -> bool:
    """Return True strictly when latest > current by semantic version tuple."""
    return parse_semver(latest) > parse_semver(current)


def check_latest_github_release(
    current_version: str,
    repo: str = DEFAULT_GITHUB_REPO,
    timeout: float = 4.5,
) -> dict[str, Any]:
    """Query GitHub Releases API for the latest tag and compare against current_version."""
    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(
        api_url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"VoidBox/{current_version}",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        latest_tag = str(payload.get("tag_name") or "").strip()
        html_url = str(payload.get("html_url") or DEFAULT_RELEASES_URL).strip()
        body = str(payload.get("body") or "").strip()
        if not latest_tag:
            return {
                "status": "error",
                "current": current_version,
                "latest": "",
                "url": DEFAULT_RELEASES_URL,
                "notes": "",
                "error": "Empty tag_name from GitHub API",
            }
        newer = is_newer_version(latest_tag, current_version)
        return {
            "status": "update_available" if newer else "up_to_date",
            "current": current_version,
            "latest": latest_tag,
            "url": html_url,
            "notes": body[:600],
            "error": "",
        }
    except urllib.error.HTTPError as exc:
        return {
            "status": "error",
            "current": current_version,
            "latest": "",
            "url": DEFAULT_RELEASES_URL,
            "notes": "",
            "error": f"GitHub API HTTP {exc.code}",
        }
    except Exception as exc:
        return {
            "status": "error",
            "current": current_version,
            "latest": "",
            "url": DEFAULT_RELEASES_URL,
            "notes": "",
            "error": str(exc)[:100],
        }
