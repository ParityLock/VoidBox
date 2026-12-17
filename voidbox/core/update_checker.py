"""GitHub Release update checker and verified one-click self-updater for VoidBox.

Checks https://api.github.com/repos/ParityLock/VoidBox/releases/latest using
stdlib urllib.request. Never auto-downloads or auto-executes on startup;
downloads and applies updates strictly when the user clicks "Update Now",
with HTTPS host allowlisting, SHA-256 verification against SHA256SUMS.txt,
and Zip-Slip path traversal protection.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable, Optional
import urllib.error
import urllib.parse
import urllib.request
import zipfile

DEFAULT_GITHUB_REPO = "ParityLock/VoidBox"
DEFAULT_RELEASES_URL = f"https://github.com/{DEFAULT_GITHUB_REPO}/releases"
_ALLOWED_DOWNLOAD_HOSTS: frozenset[str] = frozenset(
    {
        "github.com",
        "api.github.com",
        "codeload.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "raw.githubusercontent.com",
    }
)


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
        zipball_url = str(payload.get("zipball_url") or "").strip()
        assets = payload.get("assets") or []
        asset_url = ""
        asset_name = ""
        asset_size = 0
        sha256sums_url = ""
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            aname = str(asset.get("name") or "").strip()
            aurl = str(asset.get("browser_download_url") or "").strip()
            asize = int(asset.get("size") or 0)
            low = aname.lower()
            if low == "sha256sums.txt" and aurl:
                sha256sums_url = aurl
            elif low.endswith(".zip") and aurl:
                # Prefer official windows-x64 release bundle
                if not asset_url or "windows" in low:
                    asset_url = aurl
                    asset_name = aname
                    asset_size = asize
        if not latest_tag:
            return {
                "status": "error",
                "current": current_version,
                "latest": "",
                "url": DEFAULT_RELEASES_URL,
                "notes": "",
                "changelog": "",
                "asset_url": "",
                "asset_name": "",
                "asset_size": 0,
                "sha256sums_url": "",
                "zipball_url": "",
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
            "asset_url": asset_url,
            "asset_name": asset_name,
            "asset_size": asset_size,
            "sha256sums_url": sha256sums_url,
            "zipball_url": zipball_url,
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
            "asset_url": "",
            "asset_name": "",
            "asset_size": 0,
            "sha256sums_url": "",
            "zipball_url": "",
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
            "asset_url": "",
            "asset_name": "",
            "asset_size": 0,
            "sha256sums_url": "",
            "zipball_url": "",
            "error": str(exc)[:100],
        }


def is_trusted_github_url(url: str) -> bool:
    """Allow downloads strictly over HTTPS from official GitHub release hosts."""
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
        if parsed.scheme.lower() != "https":
            return False
        host = (parsed.hostname or "").lower()
        return host in _ALLOWED_DOWNLOAD_HOSTS
    except Exception:
        return False


class _TrustedGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validate every single HTTP redirect hop against the trusted GitHub HTTPS allowlist."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if not is_trusted_github_url(str(newurl or "")):
            raise urllib.error.URLError(f"Refused untrusted redirect URL: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_trusted_github_url(req: urllib.request.Request, timeout: float = 30.0):
    if not is_trusted_github_url(req.full_url):
        raise ValueError(f"Refused untrusted update URL: {req.full_url}")
    opener = urllib.request.build_opener(_TrustedGitHubRedirectHandler())
    return opener.open(req, timeout=timeout)


def parse_sha256sums(text: str) -> dict[str, str]:
    """Parse standard `<64-hex>  <filename>` SHA256SUMS.txt lines into `{lower_basename: sha256}`."""
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*([a-fA-F0-9]{64})\s+\*?(.+?)\s*$", line)
        if m:
            raw_name = m.group(2).strip().replace("\\", "/")
            base = Path(raw_name).name.lower()
            if base:
                out[base] = m.group(1).lower()
    return out


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    """Extract a ZIP archive into `dest_dir` while blocking Zip-Slip path traversal."""
    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise ValueError(f"Corrupted ZIP entry: {bad}")
        for member in zf.infolist():
            member_path = (dest_resolved / member.filename).resolve()
            try:
                member_path.relative_to(dest_resolved)
            except ValueError as exc:
                raise ValueError(f"Blocked unsafe ZIP path: {member.filename}") from exc
        zf.extractall(dest_resolved)


def _download_file(
    url: str,
    dest_path: Path,
    *,
    user_agent: str = "VoidBox-Updater",
    expected_size: int = 0,
    on_progress: Optional[Callable[[int, int, str], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
    timeout: float = 30.0,
) -> str:
    """Download `url` to `dest_path`, returning its lowercase SHA-256 hex digest."""
    if not is_trusted_github_url(url):
        raise ValueError(f"Refused untrusted update URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": user_agent}, method="GET")
    hasher = hashlib.sha256()
    downloaded = 0
    with _open_trusted_github_url(req, timeout=timeout) as resp:
        final_url = resp.geturl()
        if final_url and not is_trusted_github_url(final_url):
            raise ValueError(f"Refused untrusted redirect URL: {final_url}")
        hdr_len = resp.headers.get("Content-Length")
        total = int(hdr_len) if (hdr_len and hdr_len.isdigit()) else int(expected_size or 0)
        with dest_path.open("wb") as fh:
            while True:
                if cancel_check is not None and cancel_check():
                    raise RuntimeError("Update cancelled by user")
                chunk = resp.read(65536)
                if not chunk:
                    break
                fh.write(chunk)
                hasher.update(chunk)
                downloaded += len(chunk)
                if on_progress is not None:
                    on_progress(downloaded, total, "Downloading update...")
    return hasher.hexdigest().lower()


def download_and_stage_update(
    release_info: dict[str, Any],
    *,
    app_dir: Path,
    is_frozen: Optional[bool] = None,
    on_progress: Optional[Callable[[int, int, str], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> dict[str, Any]:
    """Download, verify, and stage the latest VoidBox release into a temp folder.

    - Frozen (`VoidBox.exe`) installs download the official `VoidBox-vX.Y.Z-windows-x64.zip`
      and verify its SHA-256 against `SHA256SUMS.txt`.
    - Non-frozen source installs download the GitHub release `zipball_url` (unless a `.git`
      repo is present, in which case `git pull --ff-only` is used if the working tree is clean).
    """
    frozen = bool(getattr(sys, "frozen", False)) if is_frozen is None else bool(is_frozen)
    latest = str(release_info.get("latest") or "").strip() or "latest"
    safe_tag = re.sub(r"[^A-Za-z0-9._-]", "_", latest)
    app_dir = Path(app_dir).resolve()

    # Source checkout with .git: ALWAYS update via `git pull --ff-only` (never overwrite a git repo with zip/exe)
    if not frozen and (app_dir / ".git").exists():
        if on_progress is not None:
            on_progress(20, 100, "Checking git working tree...")
        try:
            st = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=str(app_dir),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except Exception as exc:
            return {
                "ok": False,
                "mode": "git_pull",
                "work_root": "",
                "staging_dir": "",
                "target_dir": str(app_dir),
                "relaunch_cmd": [],
                "latest": latest,
                "error": f"Git repository detected, but 'git' failed: {exc}. Please update manually with 'git pull'.",
            }
        if st.returncode != 0:
            return {
                "ok": False,
                "mode": "git_pull",
                "work_root": "",
                "staging_dir": "",
                "target_dir": str(app_dir),
                "relaunch_cmd": [],
                "latest": latest,
                "error": "Git repository detected, but 'git status' failed. Please run 'git pull' manually.",
            }
        if st.stdout.strip():
            return {
                "ok": False,
                "mode": "git_pull",
                "work_root": "",
                "staging_dir": "",
                "target_dir": str(app_dir),
                "relaunch_cmd": [],
                "latest": latest,
                "error": "Local uncommitted git changes detected. Commit or stash them, then run 'git pull' (or click Update Now again).",
            }
        if on_progress is not None:
            on_progress(60, 100, "Pulling latest release via git...")
        pull = subprocess.run(
            ["git", "pull", "--ff-only"],
            cwd=str(app_dir),
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        if pull.returncode == 0:
            if on_progress is not None:
                on_progress(100, 100, "Updated via git. Ready to restart...")
            return {
                "ok": True,
                "mode": "git_pull",
                "work_root": "",
                "staging_dir": "",
                "target_dir": str(app_dir),
                "relaunch_cmd": [sys.executable, str(app_dir / "main.py")],
                "latest": latest,
                "error": "",
            }
        pull_err = (pull.stderr or pull.stdout or "git pull --ff-only failed").strip()[:180]
        return {
            "ok": False,
            "mode": "git_pull",
            "work_root": "",
            "staging_dir": "",
            "target_dir": str(app_dir),
            "relaunch_cmd": [],
            "latest": latest,
            "error": f"git pull --ff-only failed: {pull_err}",
        }

    work_root = Path(tempfile.gettempdir()) / f"VoidBox_Update_{safe_tag}_{os.getpid()}"
    if work_root.exists():
        shutil.rmtree(work_root, ignore_errors=True)
    work_root.mkdir(parents=True, exist_ok=True)
    staging_dir = work_root / "staging"

    try:
        if frozen:
            dl_url = str(release_info.get("asset_url") or "").strip()
            raw_asset = str(release_info.get("asset_name") or f"VoidBox-{safe_tag}-windows-x64.zip").strip()
            asset_name = Path(raw_asset.replace("\\", "/")).name
            if not asset_name or asset_name in (".", "..") or not asset_name.lower().endswith(".zip"):
                raise ValueError(f"Invalid release asset filename: {raw_asset!r}")
            expected_size = int(release_info.get("asset_size") or 0)
            sums_url = str(release_info.get("sha256sums_url") or "").strip()
            if not dl_url:
                raise RuntimeError("No Windows release .zip asset found on GitHub Release.")
            if not sums_url or not is_trusted_github_url(sums_url):
                raise ValueError("Missing trusted SHA256SUMS.txt on GitHub Release -- refusing unverified update.")
        else:
            dl_url = str(release_info.get("zipball_url") or "").strip()
            asset_name = f"VoidBox-{safe_tag}-source.zip"
            expected_size = 0
            sums_url = ""
            if not dl_url:
                raise RuntimeError("No source zipball URL available for this release.")

        zip_path = (work_root / asset_name).resolve()
        if zip_path.parent != work_root.resolve():
            raise ValueError(f"Refused unsafe archive path: {asset_name}")
        actual_sha256 = _download_file(
            dl_url,
            zip_path,
            user_agent=f"VoidBox/{release_info.get('current', '0')}",
            expected_size=expected_size,
            on_progress=on_progress,
            cancel_check=cancel_check,
        )

        # Fail-closed SHA-256 verification against SHA256SUMS.txt for frozen release bundles
        if frozen:
            if on_progress is not None:
                on_progress(95, 100, "Verifying SHA-256 checksum...")
            req = urllib.request.Request(
                sums_url,
                headers={"User-Agent": f"VoidBox/{release_info.get('current', '0')}"},
                method="GET",
            )
            with _open_trusted_github_url(req, timeout=15.0) as resp:
                sums_text = resp.read().decode("utf-8", errors="replace")
            sums_map = parse_sha256sums(sums_text)
            expected_sha = sums_map.get(asset_name.lower(), "")
            if not expected_sha:
                raise ValueError(f"SHA256SUMS.txt does not contain an entry for {asset_name}.")
            if actual_sha256 != expected_sha:
                raise ValueError(
                    f"SHA-256 mismatch for {asset_name}! Expected {expected_sha[:16]}..., got {actual_sha256[:16]}..."
                )

        if on_progress is not None:
            on_progress(98, 100, "Extracting update files...")
        safe_extract_zip(zip_path, staging_dir)

        # Unwrap single top-level directory (e.g., GitHub zipball `ParityLock-VoidBox-<sha>/`)
        entries = list(staging_dir.iterdir())
        effective_stage = staging_dir
        if len(entries) == 1 and entries[0].is_dir():
            effective_stage = entries[0]

        if frozen:
            exe_name = Path(sys.executable).name if getattr(sys, "frozen", False) else "VoidBox.exe"
            relaunch_cmd = [str(app_dir / exe_name)]
        else:
            relaunch_cmd = [sys.executable, str(app_dir / "main.py")]

        if on_progress is not None:
            on_progress(100, 100, "Update ready. Restarting VoidBox...")

        return {
            "ok": True,
            "mode": "frozen" if frozen else "source_zip",
            "work_root": str(work_root),
            "staging_dir": str(effective_stage),
            "target_dir": str(app_dir),
            "relaunch_cmd": relaunch_cmd,
            "latest": latest,
            "error": "",
        }
    except Exception as exc:
        shutil.rmtree(work_root, ignore_errors=True)
        return {
            "ok": False,
            "mode": "",
            "work_root": "",
            "staging_dir": "",
            "target_dir": str(app_dir),
            "relaunch_cmd": [],
            "latest": latest,
            "error": str(exc),
        }


def _escape_bat_path(p: str) -> str:
    """Validate and escape a path for safe use inside double-quoted .bat arguments."""
    if any(ch in p for ch in ('"', "\r", "\n")):
        raise ValueError(f"Unsafe characters in updater path: {p!r}")
    return p.replace("%", "%%")


def build_update_helper_script(
    *,
    staging_dir: Path,
    target_dir: Path,
    work_root: Path,
    current_pid: int,
    relaunch_cmd: list[str],
) -> Path:
    """Create a self-cleaning Windows batch script that waits for PID exit, copies files, and relaunches."""
    script_path = Path(work_root) / "apply_voidbox_update.bat"
    stage_s = _escape_bat_path(str(Path(staging_dir).resolve()))
    target_s = _escape_bat_path(str(Path(target_dir).resolve()))
    work_s = _escape_bat_path(str(Path(work_root).resolve()))

    if len(relaunch_cmd) == 1:
        launch_line = f'start "" /D "{target_s}" "{_escape_bat_path(relaunch_cmd[0])}"'
    else:
        exe_q = _escape_bat_path(relaunch_cmd[0])
        args_q = " ".join(f'"{_escape_bat_path(a)}"' for a in relaunch_cmd[1:])
        launch_line = f'start "" /D "{target_s}" "{exe_q}" {args_q}'

    bat = "\r\n".join(
        [
            "@echo off",
            "chcp 65001 >NUL",
            "setlocal",
            'cd /d "%TEMP%"',
            f"set PID={int(current_pid)}",
            "set /a TRIES=0",
            ":wait_exit",
            'tasklist /FI "PID eq %PID%" 2>NUL | findstr /R /C:" %PID% " >NUL',
            "if %ERRORLEVEL%==0 (",
            "  set /a TRIES+=1",
            "  if %TRIES% GEQ 25 goto do_copy",
            "  timeout /t 1 /nobreak >NUL",
            "  goto wait_exit",
            ")",
            ":do_copy",
            # Preserve user data folders & local sandbox runner config
            f'robocopy "{stage_s}" "{target_s}" /E /IS /IT /R:3 /W:1 /XD Samples Reports .git .venv __pycache__ /XF Sandbox_Runner.wsb >NUL',
            launch_line,
            f'start /b "" cmd /c "timeout /t 2 /nobreak >NUL & rmdir /S /Q "{work_s}" >NUL 2>&1"',
            "endlocal",
            "",
        ]
    )
    script_path.write_text(bat, encoding="utf-8")
    return script_path


def launch_staged_update(staged: dict[str, Any]) -> bool:
    """Spawn the detached update helper (or direct relaunch for git_pull) so the caller can quit cleanly."""
    mode = str(staged.get("mode") or "")
    relaunch_cmd = list(staged.get("relaunch_cmd") or [])
    target_dir = Path(str(staged.get("target_dir") or ".")).resolve()
    if not relaunch_cmd:
        return False

    creation_flags = 0
    if os.name == "nt":
        creation_flags = getattr(subprocess, "DETACHED_PROCESS", 0x00000008) | getattr(
            subprocess, "CREATE_NO_WINDOW", 0x08000000
        )

    if mode == "git_pull":
        subprocess.Popen(
            relaunch_cmd,
            cwd=str(target_dir),
            creationflags=creation_flags,
            close_fds=True,
        )
        return True

    staging_dir = Path(str(staged.get("staging_dir") or ""))
    work_root = Path(str(staged.get("work_root") or staging_dir.parent))
    if not staging_dir.is_dir():
        return False

    script_path = build_update_helper_script(
        staging_dir=staging_dir,
        target_dir=target_dir,
        work_root=work_root,
        current_pid=os.getpid(),
        relaunch_cmd=relaunch_cmd,
    )
    subprocess.Popen(
        ["cmd.exe", "/c", str(script_path)],
        cwd=tempfile.gettempdir(),
        creationflags=creation_flags,
        close_fds=True,
    )
    return True
