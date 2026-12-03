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


def extract_changelog_since(changelog_md: str, current_version: str, max_chars: int = 4000) -> str:
    """Extract all CHANGELOG.md sections strictly newer than `current_version`."""
    if not changelog_md:
        return ""
    cur_tuple = parse_semver(current_version)
    heading_re = re.compile(r"^##\s+\[?v?(\d+(?:\.\d+){1,2})\]?.*$", re.MULTILINE)
    matches = list(heading_re.finditer(changelog_md))
    if not matches:
        return changelog_md.strip()[:max_chars]

    sections: list[str] = []
    for idx, m in enumerate(matches):
        sec_ver = parse_semver(m.group(1))
        if sec_ver <= cur_tuple:
            break
        start = m.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(changelog_md)
        sections.append(changelog_md[start:end].strip())
        if len(sections) >= 4:
            break

    if not sections and matches:
        # Fallback: show latest top section if version comparison didn't filter
        end = matches[1].start() if len(matches) > 1 else len(changelog_md)
        sections.append(changelog_md[matches[0].start() : end].strip())

    combined = "\n\n".join(sections).strip()
    if len(combined) > max_chars:
        combined = combined[: max_chars - 40].rstrip() + "\n... (see full CHANGELOG.md on GitHub)"
    return combined


def _fetch_remote_changelog(repo: str, tag: str, current_version: str, timeout: float = 3.0) -> str:
    raw_url = f"https://raw.githubusercontent.com/{repo}/{tag}/CHANGELOG.md"
    req = urllib.request.Request(
        raw_url,
        headers={"User-Agent": f"VoidBox/{current_version}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            md_text = resp.read().decode("utf-8", errors="replace")
        return extract_changelog_since(md_text, current_version)
    except Exception:
        return ""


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
                "changelog": "",
                "error": "Empty tag_name from GitHub API",
            }
        newer = is_newer_version(latest_tag, current_version)
        changelog_text = _fetch_remote_changelog(repo, latest_tag, current_version) if newer else ""
        return {
            "status": "update_available" if newer else "up_to_date",
            "current": current_version,
            "latest": latest_tag,
            "url": html_url,
            "notes": body[:600],
            "changelog": changelog_text or body[:2000],
            "error": "",
        }
    except urllib.error.HTTPError as exc:
        return {
            "status": "error",
            "current": current_version,
            "latest": "",
            "url": DEFAULT_RELEASES_URL,
            "notes": "",
            "changelog": "",
            "error": f"GitHub API HTTP {exc.code}",
        }
    except Exception as exc:
        return {
            "status": "error",
            "current": current_version,
            "latest": "",
            "url": DEFAULT_RELEASES_URL,
            "notes": "",
            "changelog": "",
            "error": str(exc)[:100],
        }
