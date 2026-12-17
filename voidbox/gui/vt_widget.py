"""Compact VirusTotal / Threat-Intel Lookup window for VoidBox.

Features:
- Local SHA-256 computation + 10-minute local result cache (with soft-red Re-scan outline).
- Automatic upload via VT API v3: direct POST (<= 32 MB) or upload_url streaming (32-650 MB)
  with live percentage progress and smooth ring spinner animation.
- Auto-expanding window showing metadata (size, type, First Seen / Last Analysis) and
  per-engine AV breakdown with Flagged Only / All Engines toggle.
- Drag & Drop new files directly onto the window.
- Copy SHA-256, Copy Summary, Re-scan, Send to VoidBox Samples, Open VirusTotal, Upload Page.
- Pin (always-on-top) and Notify (Win32 orange taskbar flash) toggles + inline Settings
  (Theme switcher synced with VoidBox, VT API key, auto-expand, optional Pin/Notify defaults).
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
import time
from typing import Any, Callable, Optional
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser

from PyQt5.QtCore import Qt, QRectF, QTimer, pyqtSignal
from PyQt5.QtGui import QColor, QDragEnterEvent, QDropEvent, QFont, QIcon, QPainter, QPen
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from voidbox.core.paths import get_app_dir, get_meipass_dir, get_writable_data_dir
from voidbox.gui.theme import (
    PALETTE,
    THEME_LABELS,
    apply_theme,
    apply_windows_titlebar_theme,
    get_active_theme,
    save_theme_preference,
)

MAX_VT_CHECK_FILES = 15
VT_CACHE_TTL_SECONDS = 600  # 10 minutes
VT_DIRECT_UPLOAD_LIMIT = 32 * 1024 * 1024
VT_MAX_UPLOAD_LIMIT = 650 * 1024 * 1024
_COMPACT_SIZE = (355, 300)
_EXPANDED_SIZE = (530, 540)


def compute_file_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def build_lookup_urls(sha256: str) -> dict[str, str]:
    clean = (sha256 or "").strip().lower()
    return {
        "virustotal": f"https://www.virustotal.com/gui/file/{clean}",
        "virustotal_upload": "https://www.virustotal.com/gui/home/upload",
        "virustotal_apikey": "https://www.virustotal.com/gui/my-apikey",
        "malwarebazaar": f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{clean}",
        "hybrid_analysis": f"https://www.hybrid-analysis.com/search?query={clean}",
    }


def _ui_settings_path() -> Path:
    return get_writable_data_dir() / "ui_settings.json"


def _load_ui_settings() -> dict[str, Any]:
    try:
        p = _ui_settings_path()
        if p.is_file():
            loaded = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                return loaded
    except Exception:
        pass
    return {}


_SETTINGS_IO_LOCK = threading.Lock()


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(str(tmp_path), str(path))


def _save_ui_settings(updates: dict[str, Any]) -> None:
    try:
        with _SETTINGS_IO_LOCK:
            data = _load_ui_settings()
            data.update(updates)
            _atomic_write_json(_ui_settings_path(), data)
    except Exception:
        pass


def load_vt_api_key() -> str:
    saved = str(_load_ui_settings().get("vt_api_key", "")).strip()
    if saved:
        return saved
    return os.environ.get("VT_API_KEY", "").strip()


def save_vt_api_key(api_key: str) -> None:
    _save_ui_settings({"vt_api_key": api_key.strip()})


def load_vt_auto_expand() -> bool:
    return bool(_load_ui_settings().get("vt_auto_expand", True))


def save_vt_auto_expand(enabled: bool) -> None:
    _save_ui_settings({"vt_auto_expand": bool(enabled)})


def load_vt_default_pin() -> bool:
    return bool(_load_ui_settings().get("vt_default_pin", False))


def save_vt_default_pin(enabled: bool) -> None:
    _save_ui_settings({"vt_default_pin": bool(enabled)})


def load_vt_default_notify() -> bool:
    return bool(_load_ui_settings().get("vt_default_notify", False))


def save_vt_default_notify(enabled: bool) -> None:
    _save_ui_settings({"vt_default_notify": bool(enabled)})


def _vt_cache_path() -> Path:
    return get_writable_data_dir() / "vt_cache.json"


def load_cached_vt_result(sha256: str, ttl_seconds: int = VT_CACHE_TTL_SECONDS) -> Optional[dict[str, Any]]:
    key = (sha256 or "").strip().lower()
    if not key:
        return None
    try:
        p = _vt_cache_path()
        if not p.is_file():
            return None
        cache = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(cache, dict):
            return None
        entry = cache.get(key)
        if not isinstance(entry, dict):
            return None
        saved_at = float(entry.get("cached_at", 0.0))
        if (time.time() - saved_at) > ttl_seconds:
            return None
        result = dict(entry.get("result") or {})
        if result.get("status") != "found":
            return None
        result["from_cache"] = True
        result["cached_age_s"] = max(0, int(time.time() - saved_at))
        return result
    except Exception:
        return None


def save_cached_vt_result(sha256: str, result: dict[str, Any]) -> None:
    key = (sha256 or "").strip().lower()
    if not key or result.get("status") != "found":
        return
    try:
        with _SETTINGS_IO_LOCK:
            p = _vt_cache_path()
            cache: dict[str, Any] = {}
            if p.is_file():
                try:
                    loaded = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        cache = loaded
                except Exception:
                    cache = {}
            now = time.time()
            # Prune expired entries and cap cache size
            pruned = {
                k: v
                for k, v in cache.items()
                if isinstance(v, dict) and (now - float(v.get("cached_at", 0.0))) <= VT_CACHE_TTL_SECONDS * 2
            }
            clean_res = dict(result)
            clean_res["from_cache"] = False
            pruned[key] = {"cached_at": now, "result": clean_res}
            if len(pruned) > 200:
                oldest_keys = sorted(pruned.keys(), key=lambda k: float(pruned[k].get("cached_at", 0.0)))[:-200]
                for ok in oldest_keys:
                    pruned.pop(ok, None)
            _atomic_write_json(p, pruned)
    except Exception:
        pass


def copy_file_to_voidbox_samples(file_path: Path, share_dir: Optional[Path] = None) -> Path:
    """Copy a file into C:\\SandboxShare\\Samples (or override dir), avoiding overwrite collisions."""
    samples_dir = (share_dir or Path(r"C:\SandboxShare")) / "Samples"
    samples_dir.mkdir(parents=True, exist_ok=True)
    dest = samples_dir / file_path.name
    if dest.exists():
        stem = file_path.stem
        suffix = file_path.suffix
        for idx in range(1, 1000):
            cand = samples_dir / f"{stem}_{idx}{suffix}"
            if not cand.exists():
                dest = cand
                break
    shutil.copy2(str(file_path), str(dest))
    return dest


def _format_unix_ts(ts: Any) -> str:
    try:
        val = int(ts)
        if val <= 0:
            return "--"
        return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return "--"


def _format_size_bytes(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes / (1024 * 1024):.2f} MB"


def _extract_engine_rows(results_map: dict[str, Any]) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    """Return (flagged_rows, all_rows) where each row is (vendor, category, result_label)."""
    flagged: list[tuple[str, str, str]] = []
    all_rows: list[tuple[str, str, str]] = []
    for engine_name, entry in (results_map or {}).items():
        if not isinstance(entry, dict):
            continue
        cat = str(entry.get("category", "")).lower()
        res = str(entry.get("result") or cat or "undetected").strip()
        row = (str(engine_name), cat, res)
        if cat in ("malicious", "suspicious"):
            flagged.append(row)
        if cat in ("malicious", "suspicious", "undetected", "harmless"):
            all_rows.append(row)

    rank = {"malicious": 0, "suspicious": 1, "undetected": 2, "harmless": 3}
    flagged.sort(key=lambda item: (rank.get(item[1], 9), item[0].lower()))
    all_rows.sort(key=lambda item: (rank.get(item[1], 9), item[0].lower()))
    return flagged, all_rows


def fetch_virustotal_summary(sha256: str, api_key: str, timeout: float = 10.0) -> dict[str, Any]:
    """Query VirusTotal API v3 by SHA-256 hash."""
    if not api_key.strip():
        return {
            "status": "no_key",
            "malicious": 0,
            "suspicious": 0,
            "total": 0,
            "detections": [],
            "all_engines": [],
            "metadata": {},
            "message": "Set free API Key in Settings for auto-upload & live score",
        }

    url = f"https://www.virustotal.com/api/v3/files/{sha256.strip().lower()}"
    req = urllib.request.Request(
        url,
        headers={
            "x-apikey": api_key.strip(),
            "Accept": "application/json",
            "User-Agent": "VoidBox-HashCheck/1.3",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        attrs = payload.get("data", {}).get("attributes", {}) or {}
        stats = attrs.get("last_analysis_stats", {}) or {}
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        undet = int(stats.get("undetected", 0))
        harmless = int(stats.get("harmless", 0))
        total = mal + susp + undet + harmless
        detections, all_engines = _extract_engine_rows(attrs.get("last_analysis_results", {}) or {})
        meta = {
            "type_description": str(attrs.get("type_description") or attrs.get("type_tag") or "--"),
            "first_seen": _format_unix_ts(attrs.get("first_submission_date")),
            "last_analysis": _format_unix_ts(attrs.get("last_analysis_date")),
            "size": int(attrs.get("size") or 0),
        }
        return {
            "status": "found",
            "malicious": mal,
            "suspicious": susp,
            "total": total,
            "detections": detections,
            "all_engines": all_engines,
            "metadata": meta,
            "meaningful_name": str(attrs.get("meaningful_name") or ""),
            "message": f"{mal} / {total} detections",
        }
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"status": "not_found", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "all_engines": [], "metadata": {}, "message": "Not in VT DB"}
        if exc.code in (401, 403):
            return {"status": "unauthorized", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "all_engines": [], "metadata": {}, "message": "Invalid API key"}
        if exc.code == 429:
            return {"status": "rate_limited", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "all_engines": [], "metadata": {}, "message": "API quota limit"}
        return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "all_engines": [], "metadata": {}, "message": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "all_engines": [], "metadata": {}, "message": str(exc)[:60]}


def request_virustotal_rescan(sha256: str, api_key: str, timeout: float = 12.0) -> dict[str, Any]:
    """Trigger a fresh VirusTotal re-analysis for an existing hash."""
    url = f"https://www.virustotal.com/api/v3/files/{sha256.strip().lower()}/analyse"
    req = urllib.request.Request(
        url,
        data=b"",
        headers={
            "x-apikey": api_key.strip(),
            "Accept": "application/json",
            "User-Agent": "VoidBox-HashCheck/1.3",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        aid = str(payload.get("data", {}).get("id", "")).strip()
        if not aid:
            return {"status": "error", "message": "Re-scan failed (no analysis ID)"}
        return {"status": "queued", "analysis_id": aid}
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"status": "not_found", "message": "Hash not in VT DB yet"}
        if exc.code in (401, 403):
            return {"status": "unauthorized", "message": "Invalid API key"}
        if exc.code == 429:
            return {"status": "rate_limited", "message": "API quota limit"}
        return {"status": "error", "message": f"Re-scan HTTP {exc.code}"}
    except Exception as exc:
        return {"status": "error", "message": f"Re-scan error: {str(exc)[:40]}"}


def _get_large_file_upload_url(api_key: str, timeout: float = 12.0) -> tuple[Optional[str], Optional[dict[str, Any]]]:
    req = urllib.request.Request(
        "https://www.virustotal.com/api/v3/files/upload_url",
        headers={
            "x-apikey": api_key.strip(),
            "Accept": "application/json",
            "User-Agent": "VoidBox-HashCheck/1.3",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        upload_url = str(payload.get("data", "")).strip()
        if upload_url.startswith("https://"):
            return upload_url, None
        return None, {"status": "error", "message": "Invalid large upload URL"}
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            return None, {"status": "rate_limited", "message": "API quota limit"}
        if exc.code in (401, 403):
            return None, {"status": "unauthorized", "message": "Invalid API key"}
        return None, {"status": "error", "message": f"Upload URL HTTP {exc.code}"}
    except Exception as exc:
        return None, {"status": "error", "message": str(exc)[:50]}


def upload_file_to_virustotal(
    file_path: Path,
    api_key: str,
    timeout: float = 60.0,
    on_progress: Optional[Callable[[int], None]] = None,
) -> dict[str, Any]:
    """Upload file (up to 650 MB) to VirusTotal with streaming chunk progress (0-100%)."""
    try:
        file_size = file_path.stat().st_size
    except Exception as exc:
        return {"status": "error", "detections": [], "all_engines": [], "metadata": {}, "message": f"Read error: {str(exc)[:40]}"}

    if file_size > VT_MAX_UPLOAD_LIMIT:
        return {"status": "error", "detections": [], "all_engines": [], "metadata": {}, "message": "File > 650 MB (VT max limit)"}

    target_url = "https://www.virustotal.com/api/v3/files"
    if file_size > VT_DIRECT_UPLOAD_LIMIT:
        large_url, err = _get_large_file_upload_url(api_key)
        if err is not None or not large_url:
            return err or {"status": "error", "message": "Could not obtain large upload URL"}
        target_url = large_url

    parsed = urllib.parse.urlsplit(target_url)
    host = parsed.hostname or "www.virustotal.com"
    port = parsed.port or 443
    path_q = parsed.path + (f"?{parsed.query}" if parsed.query else "")

    boundary = f"----VoidBoxVT{uuid.uuid4().hex}"
    safe_name = file_path.name.replace('"', "_")
    prefix = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8")
    suffix = f"\r\n--{boundary}--\r\n".encode("utf-8")
    total_len = len(prefix) + file_size + len(suffix)

    conn = http.client.HTTPSConnection(host, port, timeout=timeout)
    try:
        conn.putrequest("POST", path_q)
        conn.putheader("x-apikey", api_key.strip())
        conn.putheader("Accept", "application/json")
        conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
        conn.putheader("Content-Length", str(total_len))
        conn.putheader("User-Agent", "VoidBox-HashCheck/1.3")
        conn.endheaders()

        conn.send(prefix)
        sent = 0
        last_pct = -1
        with file_path.open("rb") as fh:
            while True:
                chunk = fh.read(131072)  # 128 KB chunks
                if not chunk:
                    break
                conn.send(chunk)
                sent += len(chunk)
                if on_progress is not None and file_size > 0:
                    pct = min(99, int((sent * 100) / file_size))
                    if pct != last_pct:
                        last_pct = pct
                        on_progress(pct)
        conn.send(suffix)
        if on_progress is not None:
            on_progress(100)

        resp = conn.getresponse()
        raw_body = resp.read().decode("utf-8", errors="replace")
        if resp.status == 429:
            return {"status": "rate_limited", "message": "API quota limit"}
        if resp.status in (401, 403):
            return {"status": "unauthorized", "message": "Invalid API key"}
        if resp.status >= 400:
            return {"status": "error", "message": f"Upload HTTP {resp.status}"}
        payload = json.loads(raw_body)
        analysis_id = str(payload.get("data", {}).get("id", "")).strip()
        if not analysis_id:
            return {"status": "error", "message": "Upload failed (no analysis ID)"}
        return {"status": "queued", "analysis_id": analysis_id}
    except Exception as exc:
        return {"status": "error", "message": f"Upload error: {str(exc)[:45]}"}
    finally:
        try:
            conn.close()
        except Exception:
            pass


def poll_virustotal_analysis(
    analysis_id: str,
    api_key: str,
    sha256: str = "",
    max_wait_s: float = 120.0,
    poll_interval_s: float = 3.0,
    on_progress: Optional[Callable[[str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> dict[str, Any]:
    """Poll VirusTotal analysis status until completed or timeout."""
    url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id.strip()}"
    deadline = time.monotonic() + max_wait_s
    while time.monotonic() < deadline:
        req = urllib.request.Request(
            url,
            headers={
                "x-apikey": api_key.strip(),
                "Accept": "application/json",
                "User-Agent": "VoidBox-HashCheck/1.3",
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            attrs = payload.get("data", {}).get("attributes", {}) or {}
            st = str(attrs.get("status", "")).lower()
            if st == "completed":
                # Try fetching full file metadata (type_description, first_seen) if sha256 known
                if sha256:
                    full = fetch_virustotal_summary(sha256, api_key)
                    if full.get("status") == "found":
                        return full
                stats = attrs.get("stats", {}) or {}
                mal = int(stats.get("malicious", 0))
                susp = int(stats.get("suspicious", 0))
                undet = int(stats.get("undetected", 0))
                harmless = int(stats.get("harmless", 0))
                total = mal + susp + undet + harmless
                detections, all_engines = _extract_engine_rows(attrs.get("results", {}) or {})
                return {
                    "status": "found",
                    "malicious": mal,
                    "suspicious": susp,
                    "total": total,
                    "detections": detections,
                    "all_engines": all_engines,
                    "metadata": {"last_analysis": _format_unix_ts(attrs.get("date"))},
                    "message": f"{mal} / {total} detections",
                }
            if on_progress is not None:
                on_progress(f"Scanning on VirusTotal ({st or 'queued'})...")
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                if on_progress is not None:
                    on_progress("VT rate limit (4/min) -- waiting...")
                if cancel_event is not None:
                    if cancel_event.wait(16.0):
                        return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "all_engines": [], "metadata": {}, "message": "Cancelled"}
                else:
                    time.sleep(16.0)
                continue
            return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "all_engines": [], "metadata": {}, "message": f"Poll HTTP {exc.code}"}
        except Exception as exc:
            return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "all_engines": [], "metadata": {}, "message": str(exc)[:50]}
        if cancel_event is not None:
            if cancel_event.wait(poll_interval_s):
                return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "all_engines": [], "metadata": {}, "message": "Cancelled"}
        else:
            time.sleep(poll_interval_s)
    return {"status": "timeout", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "all_engines": [], "metadata": {}, "message": "Still scanning on VT"}


def _find_chromium_browser() -> Optional[str]:
    candidates = [
        shutil.which("chrome"),
        shutil.which("msedge"),
        shutil.which("brave"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
    ]
    for cand in candidates:
        if cand and os.path.isfile(cand):
            return cand
    return None


def open_url_in_mini_browser(url: str) -> bool:
    """Open URL in an independent Chromium --app window when available, else default browser."""
    browser = _find_chromium_browser()
    if browser:
        try:
            subprocess.Popen(
                [browser, f"--app={url}", "--window-size=960,720"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except Exception:
            pass
    try:
        return bool(webbrowser.open_new(url))
    except Exception:
        return False


def filter_target_files(raw_paths: list[str], max_files: int = MAX_VT_CHECK_FILES) -> list[Path]:
    """Keep only existing regular files (ignoring folders) up to max_files."""
    result: list[Path] = []
    seen: set[str] = set()
    for raw in raw_paths:
        if not raw or not raw.strip():
            continue
        p = Path(raw.strip().strip('"'))
        try:
            if not p.is_file():
                continue
            norm = os.path.normcase(str(p.resolve()))
        except Exception:
            continue
        if norm not in seen:
            seen.add(norm)
            result.append(p)
        if len(result) >= max_files:
            break
    return result


def _flash_taskbar_orange(widget: QWidget) -> None:
    """Flash the Windows taskbar icon orange until the user focuses the window."""
    try:
        QApplication.alert(widget, 0)
    except Exception:
        pass
    if os.name != "nt":
        return
    try:
        hwnd = int(widget.winId())
        if not hwnd:
            return

        class FLASHWINFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.UINT),
                ("hwnd", wintypes.HWND),
                ("dwFlags", wintypes.DWORD),
                ("uCount", wintypes.UINT),
                ("dwTimeout", wintypes.DWORD),
            ]

        info = FLASHWINFO(
            ctypes.sizeof(FLASHWINFO),
            wintypes.HWND(hwnd),
            0x00000003 | 0x0000000C,
            0,
            0,
        )
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.FlashWindowEx.argtypes = [ctypes.POINTER(FLASHWINFO)]
        user32.FlashWindowEx.restype = wintypes.BOOL
        user32.FlashWindowEx(ctypes.byref(info))
    except Exception:
        pass


def _load_window_icon() -> Optional[QIcon]:
    candidates = [get_app_dir() / "assets" / "voidbox.ico"]
    meipass = get_meipass_dir()
    if meipass is not None:
        candidates.insert(0, meipass / "assets" / "voidbox.ico")
    for p in candidates:
        if p.is_file():
            return QIcon(str(p))
    return None


class VTSettingsDialog(QDialog):
    """Inline settings dialog: VT API key, Theme selector, auto-expand, Pin/Notify defaults."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("VoidBox VirusTotal Settings")
        self.setMinimumWidth(440)
        self.selected_theme = get_active_theme()

        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        info = QLabel(
            "Enter your personal free VirusTotal API v3 key to enable automatic file upload "
            "(up to 650 MB), live ring scores, and per-engine AV results directly inside this window."
        )
        info.setWordWrap(True)
        info.setObjectName("MutedLabel")
        layout.addWidget(info)

        key_row = QHBoxLayout()
        self.key_edit = QLineEdit(load_vt_api_key())
        self.key_edit.setEchoMode(QLineEdit.PasswordEchoOnEdit)
        self.key_edit.setPlaceholderText("Paste 64-character VirusTotal API key...")
        key_row.addWidget(self.key_edit, 1)

        btn_get = QPushButton("Get Free Key")
        btn_get.setProperty("compact", True)
        btn_get.clicked.connect(lambda: open_url_in_mini_browser("https://www.virustotal.com/gui/my-apikey"))
        key_row.addWidget(btn_get)
        layout.addLayout(key_row)

        sec_warn = QLabel(
            "Security tip: Keep your VT API key on your host PC only. Avoid entering it inside Windows Sandbox "
            "when detonating info-stealers -- use 'VT Web' (no key required) inside the VM, or scan quarantined "
            "files back on your host."
        )
        sec_warn.setWordWrap(True)
        sec_warn.setStyleSheet("color: #f59e0b; font-size: 8.5pt;")
        layout.addWidget(sec_warn)

        theme_row = QHBoxLayout()
        theme_row.addWidget(QLabel("Theme:"))
        self.theme_combo = QComboBox()
        current_theme = get_active_theme()
        for tid, label in THEME_LABELS.items():
            self.theme_combo.addItem(label, tid)
        idx = self.theme_combo.findData(current_theme)
        if idx >= 0:
            self.theme_combo.setCurrentIndex(idx)
        theme_row.addWidget(self.theme_combo, 1)
        layout.addLayout(theme_row)

        self.chk_expand = QCheckBox("Expand window automatically to show AV engine results when scan finishes")
        self.chk_expand.setChecked(load_vt_auto_expand())
        layout.addWidget(self.chk_expand)

        self.chk_def_pin = QCheckBox("Enable Pin (Always on Top) by default on new windows")
        self.chk_def_pin.setChecked(load_vt_default_pin())
        layout.addWidget(self.chk_def_pin)

        self.chk_def_notify = QCheckBox("Enable Notify (orange taskbar flash) by default on new windows")
        self.chk_def_notify.setChecked(load_vt_default_notify())
        layout.addWidget(self.chk_def_notify)

        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def save(self) -> tuple[bool, bool]:
        old_key = load_vt_api_key()
        new_key = self.key_edit.text().strip()
        save_vt_api_key(new_key)
        save_vt_auto_expand(self.chk_expand.isChecked())
        save_vt_default_pin(self.chk_def_pin.isChecked())
        save_vt_default_notify(self.chk_def_notify.isChecked())

        chosen_theme = str(self.theme_combo.currentData() or get_active_theme())
        theme_changed = chosen_theme != get_active_theme()
        self.selected_theme = chosen_theme
        save_theme_preference(chosen_theme)
        return (new_key != old_key), theme_changed


class DetectionRingWidget(QWidget):
    """Compact circular detection score ring with smooth spinner or upload-percent arc."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumSize(108, 108)
        self.setMaximumSize(118, 118)
        self._malicious = 0
        self._total = 0
        self._label = "..."
        self._state = "loading"  # loading | upload | found | no_key | error
        self._upload_pct = 0
        self._spin_angle = 90
        self._spin_timer = QTimer(self)
        self._spin_timer.setInterval(30)
        self._spin_timer.timeout.connect(self._on_spin_tick)
        self._spin_timer.start()

    def _on_spin_tick(self) -> None:
        self._spin_angle = (self._spin_angle - 8) % 360
        self.update()

    def set_result(
        self,
        state: str,
        malicious: int = 0,
        total: int = 0,
        label: str = "",
        upload_pct: int = 0,
    ) -> None:
        self._state = state
        self._malicious = max(0, malicious)
        self._total = max(0, total)
        self._upload_pct = max(0, min(100, int(upload_pct)))
        self._label = label or (f"{self._malicious}/{self._total}" if state == "found" else state.upper())
        if state == "loading":
            if not self._spin_timer.isActive():
                self._spin_timer.start()
        else:
            if self._spin_timer.isActive():
                self._spin_timer.stop()
        self.update()

    def paintEvent(self, _event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)

        side = min(self.width(), self.height()) - 14
        x = (self.width() - side) / 2.0
        y = (self.height() - side) / 2.0
        rect = QRectF(x, y, side, side)

        track_color = QColor(PALETTE.get("border_hi", "#36415a"))
        if self._state == "found":
            if self._malicious == 0:
                ring_color = QColor(PALETTE.get("good", "#22c55e"))
            elif self._malicious <= 4:
                ring_color = QColor(PALETTE.get("warn", "#f59e0b"))
            else:
                ring_color = QColor(PALETTE.get("danger", "#ef4444"))
        elif self._state in ("no_key", "loading", "upload"):
            ring_color = QColor(PALETTE.get("accent", "#3b82f6"))
        else:
            ring_color = QColor(PALETTE.get("muted", "#8b95a7"))

        track_pen = QPen(track_color, 7.0)
        track_pen.setCapStyle(Qt.RoundCap)
        painter.setPen(track_pen)
        painter.drawEllipse(rect)

        if self._state == "loading":
            arc_pen = QPen(ring_color, 7.0)
            arc_pen.setCapStyle(Qt.RoundCap)
            painter.setPen(arc_pen)
            painter.drawArc(rect, self._spin_angle * 16, -95 * 16)
        elif self._state == "upload":
            span = int(-round((self._upload_pct / 100.0) * 360 * 16))
            arc_pen = QPen(ring_color, 7.0)
            arc_pen.setCapStyle(Qt.RoundCap)
            painter.setPen(arc_pen)
            painter.drawArc(rect, 90 * 16, span)
        elif self._state == "found":
            ratio = 1.0 if self._malicious == 0 else min(1.0, max(0.08, self._malicious / max(1, self._total)))
            span = int(-round(ratio * 360 * 16))
            arc_pen = QPen(ring_color, 7.0)
            arc_pen.setCapStyle(Qt.RoundCap)
            painter.setPen(arc_pen)
            painter.drawArc(rect, 90 * 16, span)
        elif self._state == "no_key":
            arc_pen = QPen(ring_color, 7.0)
            painter.setPen(arc_pen)
            painter.drawArc(rect, 90 * 16, -360 * 16)

        painter.setPen(QColor(PALETTE.get("text", "#e6e9ef")))
        font = QFont("Consolas", 11, QFont.Bold)
        painter.setFont(font)
        painter.drawText(rect, Qt.AlignCenter, self._label)
        painter.end()


class VirusTotalMiniWindow(QWidget):
    """Compact VirusTotal check window with Drag&Drop, caching, Re-scan, metadata, and theme sync."""

    _result_ready = pyqtSignal(dict)
    _progress_update = pyqtSignal(int, str, str, str, int)
    _sha_ready = pyqtSignal(int, str)

    def __init__(self, file_path: Path, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._file_path = file_path
        self._filename = file_path.name
        self._sha256 = ""
        self._urls: dict[str, str] = {}
        self._last_result: dict[str, Any] = {}
        self._show_all_engines = False
        self._scan_token = 0

        self.setAcceptDrops(True)
        icon = _load_window_icon()
        if icon is not None:
            self.setWindowIcon(icon)

        self.setWindowTitle(f"{self._filename} - VirusTotal Check...")
        self.setMinimumSize(_COMPACT_SIZE[0], _COMPACT_SIZE[1])
        self.resize(_COMPACT_SIZE[0], _COMPACT_SIZE[1])

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(7)

        # Header row: filename + Notify + Pin
        top_bar = QHBoxLayout()
        top_bar.setSpacing(6)
        self.name_label = QLabel(self._filename)
        self.name_label.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.name_label.setWordWrap(True)
        self.name_label.setStyleSheet("font-weight: 600; font-size: 10pt;")
        self.name_label.setToolTip(f"{file_path}\n(Tip: drag & drop any other file onto this window to scan it)")
        top_bar.addWidget(self.name_label, 1)

        self.btn_notify = QPushButton("Notify")
        self.btn_notify.setProperty("compact", True)
        self.btn_notify.setCheckable(True)
        self.btn_notify.setChecked(load_vt_default_notify())
        self.btn_notify.setToolTip("Flash taskbar orange when VirusTotal scan finishes")
        top_bar.addWidget(self.btn_notify)

        self.btn_pin = QPushButton("Pin")
        self.btn_pin.setProperty("compact", True)
        self.btn_pin.setCheckable(True)
        self.btn_pin.setChecked(load_vt_default_pin())
        self.btn_pin.setToolTip("Keep this window always on top")
        self.btn_pin.toggled.connect(self._on_pin_toggled)
        top_bar.addWidget(self.btn_pin)
        root.addLayout(top_bar)

        # Detection Ring
        ring_row = QHBoxLayout()
        ring_row.addStretch(1)
        self.ring = DetectionRingWidget()
        ring_row.addWidget(self.ring)
        ring_row.addStretch(1)
        root.addLayout(ring_row)

        # Status & metadata labels
        self.status_label = QLabel("Computing SHA-256...")
        self.status_label.setObjectName("MutedLabel")
        self.status_label.setAlignment(Qt.AlignCenter)
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)

        self.meta_label = QLabel("")
        self.meta_label.setObjectName("MutedLabel")
        self.meta_label.setAlignment(Qt.AlignCenter)
        self.meta_label.setWordWrap(True)
        self.meta_label.setVisible(False)
        root.addWidget(self.meta_label)

        # Toolbar above table (shown when expanded): Flagged Only / All Engines + Copy SHA + Copy Summary + Re-scan
        self.tools_row_widget = QWidget()
        tools_row = QHBoxLayout(self.tools_row_widget)
        tools_row.setContentsMargins(0, 0, 0, 0)
        tools_row.setSpacing(6)

        self.btn_toggle_engines = QPushButton("Flagged Only")
        self.btn_toggle_engines.setProperty("compact", True)
        self.btn_toggle_engines.setCheckable(True)
        self.btn_toggle_engines.setToolTip("Toggle between flagged detections only and all AV engines")
        self.btn_toggle_engines.toggled.connect(self._on_toggle_engines)
        tools_row.addWidget(self.btn_toggle_engines)

        self.btn_copy_sha = QPushButton("Copy SHA")
        self.btn_copy_sha.setProperty("compact", True)
        self.btn_copy_sha.clicked.connect(self._on_copy_sha)
        tools_row.addWidget(self.btn_copy_sha)

        self.btn_copy_summary = QPushButton("Copy Summary")
        self.btn_copy_summary.setProperty("compact", True)
        self.btn_copy_summary.clicked.connect(self._on_copy_summary)
        tools_row.addWidget(self.btn_copy_summary)

        self.btn_rescan = QPushButton("Re-scan")
        self.btn_rescan.setProperty("compact", True)
        self.btn_rescan.setToolTip("Force a fresh scan on VirusTotal (soft red outline indicates cached result)")
        self.btn_rescan.clicked.connect(self._on_rescan_clicked)
        tools_row.addWidget(self.btn_rescan)
        self.tools_row_widget.setVisible(False)
        root.addWidget(self.tools_row_widget)

        # AV engine results table (hidden while compact)
        self.results_table = QTableWidget(0, 2)
        self.results_table.setHorizontalHeaderLabels(["AV Engine", "Detection"])
        self.results_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.results_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.verticalHeader().setDefaultSectionSize(26)
        self.results_table.setMinimumHeight(120)
        self.results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.results_table.setVisible(False)
        root.addWidget(self.results_table, 1)

        # Primary action row
        primary_row = QHBoxLayout()
        primary_row.setSpacing(6)
        self.btn_open_vt = QPushButton("Open VirusTotal")
        self.btn_open_vt.setObjectName("PrimaryButton")
        self.btn_open_vt.setEnabled(False)
        self.btn_open_vt.clicked.connect(lambda: self._open_site("virustotal"))
        primary_row.addWidget(self.btn_open_vt, 1)

        self.btn_send_samples = QPushButton("Send to VoidBox Samples")
        self.btn_send_samples.setProperty("compact", True)
        self.btn_send_samples.setToolTip(r"Copy this file into C:\SandboxShare\Samples for Windows Sandbox analysis")
        self.btn_send_samples.clicked.connect(self._on_send_to_samples)
        primary_row.addWidget(self.btn_send_samples)
        root.addLayout(primary_row)

        # Bottom utility row
        extra_row = QHBoxLayout()
        extra_row.setSpacing(6)
        self.btn_upload_vt = QPushButton("Upload Page")
        self.btn_upload_vt.setProperty("compact", True)
        self.btn_upload_vt.setToolTip("Open VirusTotal web upload page")
        self.btn_upload_vt.clicked.connect(lambda: self._open_site("virustotal_upload"))

        self.btn_mb = QPushButton("Bazaar")
        self.btn_mb.setProperty("compact", True)
        self.btn_mb.setToolTip("Search SHA-256 on MalwareBazaar")
        self.btn_mb.setEnabled(False)
        self.btn_mb.clicked.connect(lambda: self._open_site("malwarebazaar"))

        self.btn_ha = QPushButton("Hybrid")
        self.btn_ha.setProperty("compact", True)
        self.btn_ha.setToolTip("Search SHA-256 on Hybrid Analysis")
        self.btn_ha.setEnabled(False)
        self.btn_ha.clicked.connect(lambda: self._open_site("hybrid_analysis"))

        self.btn_settings = QPushButton("Settings")
        self.btn_settings.setProperty("compact", True)
        self.btn_settings.setToolTip("Configure Theme, VirusTotal API key, auto-expand, and Pin/Notify defaults")
        self.btn_settings.clicked.connect(self._on_open_settings)

        extra_row.addWidget(self.btn_upload_vt, 1)
        extra_row.addWidget(self.btn_mb, 1)
        extra_row.addWidget(self.btn_ha, 1)
        extra_row.addWidget(self.btn_settings, 1)
        root.addLayout(extra_row)

        self._result_ready.connect(self._apply_lookup_result)
        self._progress_update.connect(self._apply_progress)
        self._sha_ready.connect(self._apply_sha_ready)
        self._closed = False
        self._cancel_event = threading.Event()
        self._scan_started_at = time.monotonic()
        self._base_status_text = "Computing SHA-256..."
        self._elapsed_timer = QTimer(self)
        self._elapsed_timer.setInterval(1000)
        self._elapsed_timer.timeout.connect(self._on_elapsed_tick)

        if self.btn_pin.isChecked():
            self.setWindowFlag(Qt.WindowStaysOnTopHint, True)

        self._start_lookup(force_rescan=False)

    # --- Drag & Drop ---
    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        if event.mimeData().hasUrls():
            for url in event.mimeData().urls():
                if url.isLocalFile() and Path(url.toLocalFile()).is_file():
                    event.acceptProposedAction()
                    return
        event.ignore()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        for url in event.mimeData().urls():
            if url.isLocalFile():
                cand = Path(url.toLocalFile())
                if cand.is_file():
                    self.load_new_file(cand)
                    event.acceptProposedAction()
                    return

    def load_new_file(self, new_path: Path) -> None:
        self._file_path = new_path
        self._filename = new_path.name
        self._sha256 = ""
        self._urls = {}
        self._last_result = {}
        self.name_label.setText(self._filename)
        self.name_label.setToolTip(f"{new_path}\n(Tip: drag & drop any other file onto this window to scan it)")
        self._start_lookup(force_rescan=False)

    def _on_elapsed_tick(self) -> None:
        secs = max(0, int(time.monotonic() - self._scan_started_at))
        self.status_label.setText(f"{self._base_status_text} ({secs}s)")

    def _apply_sha_ready(self, token: int, sha: str) -> None:
        if token != self._scan_token or not sha:
            return
        self._sha256 = sha
        self._urls = build_lookup_urls(sha)
        self.btn_open_vt.setEnabled(True)
        self.btn_mb.setEnabled(True)
        self.btn_ha.setEnabled(True)

    def _apply_progress(self, token: int, title_suffix: str, ring_text: str, status_text: str, upload_pct: int) -> None:
        if token != self._scan_token:
            return
        self.setWindowTitle(f"{self._filename} - {title_suffix}")
        if upload_pct > 0:
            self.ring.set_result("upload", label=ring_text, upload_pct=upload_pct)
        else:
            self.ring.set_result("loading", label=ring_text)
        self._base_status_text = status_text
        secs = max(0, int(time.monotonic() - self._scan_started_at))
        self.status_label.setText(f"{status_text} ({secs}s)" if secs > 0 else status_text)
        if self._sha256:
            self._urls = build_lookup_urls(self._sha256)
            self.btn_open_vt.setEnabled(True)
            self.btn_mb.setEnabled(True)
            self.btn_ha.setEnabled(True)

    def _set_rescan_cached_highlight(self, is_cached: bool) -> None:
        if is_cached:
            self.btn_rescan.setStyleSheet(
                "QPushButton { border: 1px solid #ef4444; }"
                "QPushButton:hover { border: 1px solid #f87171; }"
            )
            self.btn_rescan.setToolTip("Loaded from local 10-min cache -- click Re-scan for a fresh VirusTotal check")
        else:
            self.btn_rescan.setStyleSheet("")
            self.btn_rescan.setToolTip("Force a fresh scan on VirusTotal")

    def showEvent(self, event: Any) -> None:  # noqa: N802
        super().showEvent(event)
        apply_windows_titlebar_theme(self)

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        self._closed = True
        self._cancel_event.set()
        try:
            self._elapsed_timer.stop()
        except Exception:
            pass
        try:
            self.ring._spin_timer.stop()
        except Exception:
            pass
        super().closeEvent(event)

    def _safe_emit_sha(self, token: int, sha: str) -> None:
        if self._closed:
            return
        try:
            self._sha_ready.emit(token, sha)
        except RuntimeError:
            self._closed = True

    def _safe_emit_progress(self, token: int, title: str, ring_label: str, status_msg: str, pct: int) -> None:
        if self._closed:
            return
        try:
            self._progress_update.emit(token, title, ring_label, status_msg, pct)
        except RuntimeError:
            self._closed = True

    def _safe_emit_result(self, payload: dict[str, Any]) -> None:
        if self._closed:
            return
        try:
            self._result_ready.emit(payload)
        except RuntimeError:
            self._closed = True

    def _start_lookup(self, force_rescan: bool = False) -> None:
        self._scan_token += 1
        token = self._scan_token
        self._cancel_event.set()
        cancel_ev = threading.Event()
        self._cancel_event = cancel_ev

        self.results_table.setVisible(False)
        self.results_table.setRowCount(0)
        self.tools_row_widget.setVisible(False)
        self.meta_label.setVisible(False)
        self._set_rescan_cached_highlight(False)
        self.resize(_COMPACT_SIZE[0], _COMPACT_SIZE[1])
        self.setWindowTitle(f"{self._filename} - VirusTotal Check...")
        self.ring.set_result("loading", label="...")
        self._scan_started_at = time.monotonic()
        self._base_status_text = "Computing SHA-256..."
        self._elapsed_timer.start()

        file_path = self._file_path

        def _worker() -> None:
            if self._closed or cancel_ev.is_set():
                return
            try:
                sha = compute_file_sha256(file_path)
            except Exception as exc:
                self._safe_emit_result({"token": token, "status": "error", "sha256": "", "detections": [], "all_engines": [], "metadata": {}, "message": f"Read error: {exc}"})
                return
            self._safe_emit_sha(token, sha)

            if not force_rescan:
                cached = load_cached_vt_result(sha)
                if cached is not None:
                    cached["sha256"] = sha
                    cached["token"] = token
                    self._safe_emit_result(cached)
                    return

            api_key = load_vt_api_key()
            if not api_key:
                self._safe_emit_result(
                    {
                        "token": token,
                        "status": "no_key",
                        "sha256": sha,
                        "malicious": 0,
                        "total": 0,
                        "detections": [],
                        "all_engines": [],
                        "metadata": {},
                        "message": "No API key set. Click Settings to add a free VT key for auto-upload, or use Upload Page.",
                    }
                )
                return

            if force_rescan:
                self._safe_emit_progress(token, "VirusTotal Re-scan...", "SCAN", "Requesting fresh VirusTotal re-scan...", 0)
                rs = request_virustotal_rescan(sha, api_key)
                if self._closed or cancel_ev.is_set():
                    return
                if rs.get("status") == "queued" and rs.get("analysis_id"):
                    res = poll_virustotal_analysis(
                        str(rs["analysis_id"]),
                        api_key,
                        sha256=sha,
                        on_progress=lambda msg: self._safe_emit_progress(token, "VirusTotal Scanning...", "SCAN", msg, 0),
                        cancel_event=cancel_ev,
                    )
                elif rs.get("status") == "not_found":
                    res = self._upload_and_poll(token, file_path, sha, api_key, cancel_ev)
                else:
                    res = rs
            else:
                self._safe_emit_progress(token, "VirusTotal Check...", "CHK", "Checking hash on VirusTotal...", 0)
                res = fetch_virustotal_summary(sha, api_key)
                if self._closed or cancel_ev.is_set():
                    return
                if res.get("status") == "rate_limited":
                    self._safe_emit_progress(token, "VirusTotal Wait...", "WAIT", "VT rate limit (4/min) -- retrying...", 0)
                    if cancel_ev.wait(16.0) or self._closed:
                        return
                    res = fetch_virustotal_summary(sha, api_key)
                if res.get("status") == "not_found":
                    res = self._upload_and_poll(token, file_path, sha, api_key, cancel_ev)

            if self._closed or cancel_ev.is_set():
                return
            res["sha256"] = sha
            res["token"] = token
            res["from_cache"] = False
            if res.get("status") == "found":
                save_cached_vt_result(sha, res)
            self._safe_emit_result(res)

        threading.Thread(target=_worker, name="VoidBox-VTCheck", daemon=True).start()

    def _upload_and_poll(
        self,
        token: int,
        file_path: Path,
        sha: str,
        api_key: str,
        cancel_ev: threading.Event,
    ) -> dict[str, Any]:
        if self._closed or cancel_ev.is_set():
            return {"status": "error", "message": "Closed"}
        self._safe_emit_progress(token, "VirusTotal Uploading...", "0%", "Uploading file to VirusTotal...", 1)
        up = upload_file_to_virustotal(
            file_path,
            api_key,
            on_progress=lambda pct: self._safe_emit_progress(
                token, f"VirusTotal Uploading {pct}%", f"{pct}%", f"Uploading file to VirusTotal ({pct}%)...", pct
            ),
        )
        if self._closed or cancel_ev.is_set():
            return {"status": "error", "message": "Closed"}
        if up.get("status") == "rate_limited":
            self._safe_emit_progress(token, "VirusTotal Wait...", "WAIT", "VT rate limit (4/min) -- retrying upload...", 0)
            if cancel_ev.wait(16.0) or self._closed:
                return {"status": "error", "message": "Closed"}
            up = upload_file_to_virustotal(file_path, api_key)
        if up.get("status") == "queued" and up.get("analysis_id"):
            return poll_virustotal_analysis(
                str(up["analysis_id"]),
                api_key,
                sha256=sha,
                on_progress=lambda msg: self._safe_emit_progress(token, "VirusTotal Scanning...", "SCAN", msg, 0),
                cancel_event=cancel_ev,
            )
        return up

    def _render_engine_table(self) -> None:
        res = self._last_result
        total = int(res.get("total", 0))
        detections = list(res.get("detections") or [])
        all_engines = list(res.get("all_engines") or [])

        rows = all_engines if self._show_all_engines else detections
        self.results_table.setRowCount(0)

        if rows:
            self.results_table.setRowCount(len(rows))
            for r_idx, (vendor, cat, label) in enumerate(rows):
                v_item = QTableWidgetItem(vendor)
                d_item = QTableWidgetItem(label)
                if cat == "malicious":
                    d_item.setForeground(QColor(PALETTE.get("danger", "#ef4444")))
                elif cat == "suspicious":
                    d_item.setForeground(QColor(PALETTE.get("warn", "#f59e0b")))
                else:
                    d_item.setForeground(QColor(PALETTE.get("good", "#22c55e")))
                self.results_table.setItem(r_idx, 0, v_item)
                self.results_table.setItem(r_idx, 1, d_item)
        else:
            self.results_table.setRowCount(1)
            self.results_table.setItem(0, 0, QTableWidgetItem("All Engines"))
            ok_item = QTableWidgetItem(f"0 / {total} detections (Clean)")
            ok_item.setForeground(QColor(PALETTE.get("good", "#22c55e")))
            self.results_table.setItem(0, 1, ok_item)

    def _apply_lookup_result(self, res: dict[str, Any]) -> None:
        if int(res.get("token", self._scan_token)) != self._scan_token:
            return
        self._elapsed_timer.stop()
        self._last_result = dict(res)
        self._sha256 = str(res.get("sha256", ""))
        self._urls = build_lookup_urls(self._sha256) if self._sha256 else {}
        has_hash = bool(self._sha256)
        self.btn_open_vt.setEnabled(has_hash)
        self.btn_mb.setEnabled(has_hash)
        self.btn_ha.setEnabled(has_hash)

        status = str(res.get("status", "error"))
        mal = int(res.get("malicious", 0))
        total = int(res.get("total", 0))
        msg = str(res.get("message", ""))
        from_cache = bool(res.get("from_cache", False))
        meta = dict(res.get("metadata") or {})

        self._set_rescan_cached_highlight(from_cache)

        if status == "found":
            cache_tag = " [cached]" if from_cache else ""
            self.setWindowTitle(f"{self._filename} - VirusTotal | {mal}/{total}")
            self.ring.set_result("found", malicious=mal, total=total, label=f"{mal}/{total}")
            self.status_label.setText(f"SHA256: {self._sha256[:16]}... | {msg}{cache_tag}")

            try:
                fsize = meta.get("size") or self._file_path.stat().st_size
            except Exception:
                fsize = 0
            ftype = meta.get("type_description") or "--"
            first_seen = meta.get("first_seen") or "--"
            last_scan = meta.get("last_analysis") or "--"
            self.meta_label.setText(
                f"{_format_size_bytes(int(fsize))} | {ftype} | First: {first_seen} | Last: {last_scan}"
            )
            self.meta_label.setVisible(True)
            self.tools_row_widget.setVisible(True)
            self._render_engine_table()
            if load_vt_auto_expand():
                self.results_table.setVisible(True)
                self.resize(_EXPANDED_SIZE[0], _EXPANDED_SIZE[1])
            if self.btn_notify.isChecked() and not from_cache:
                _flash_taskbar_orange(self)
        elif status == "no_key":
            self.setWindowTitle(f"{self._filename} - VirusTotal | Setup")
            self.ring.set_result("no_key", label="VT")
            self.status_label.setText(msg)
            self.tools_row_widget.setVisible(True)
        elif status == "timeout":
            self.setWindowTitle(f"{self._filename} - VirusTotal | Scanning")
            self.ring.set_result("loading", label="SCAN")
            self.status_label.setText("Uploaded! Still scanning -- click Open VirusTotal")
            self.tools_row_widget.setVisible(bool(self._sha256))
            if self.btn_notify.isChecked():
                _flash_taskbar_orange(self)
        else:
            self.setWindowTitle(f"{self._filename} - VirusTotal | {msg}")
            self.ring.set_result("error", label="ERR")
            self.status_label.setText(msg or "Lookup failed")
            self.tools_row_widget.setVisible(bool(self._sha256))
            if self.btn_notify.isChecked():
                _flash_taskbar_orange(self)

    def _on_toggle_engines(self, checked: bool) -> None:
        self._show_all_engines = bool(checked)
        self.btn_toggle_engines.setText("All Engines" if checked else "Flagged Only")
        if self._last_result.get("status") == "found":
            self._render_engine_table()
            if not self.results_table.isVisible():
                self.results_table.setVisible(True)
                self.resize(_EXPANDED_SIZE[0], _EXPANDED_SIZE[1])

    def _on_copy_sha(self) -> None:
        if not self._sha256:
            return
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self._sha256)
            self.status_label.setText(f"Copied SHA-256: {self._sha256[:20]}...")

    def _on_copy_summary(self) -> None:
        mal = int(self._last_result.get("malicious", 0))
        total = int(self._last_result.get("total", 0))
        score = f"{mal}/{total}" if self._last_result.get("status") == "found" else "N/A"
        summary = f"{self._filename} | {score} | {self._sha256}"
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(summary)
            self.status_label.setText("Copied summary to clipboard.")

    def _on_rescan_clicked(self) -> None:
        self._start_lookup(force_rescan=True)

    def _on_send_to_samples(self) -> None:
        try:
            dest = copy_file_to_voidbox_samples(self._file_path)
            self.status_label.setText(f"Sent to VoidBox Samples: {dest.name}")
        except Exception as exc:
            self.status_label.setText(f"Copy failed: {str(exc)[:60]}")

    def _open_site(self, key: str) -> None:
        url = self._urls.get(key)
        if not url and key == "virustotal_upload":
            url = "https://www.virustotal.com/gui/home/upload"
        if url:
            open_url_in_mini_browser(url)

    def _on_pin_toggled(self, pinned: bool) -> None:
        was_visible = self.isVisible()
        self.setWindowFlag(Qt.WindowStaysOnTopHint, bool(pinned))
        if was_visible:
            self.show()
            self.raise_()

    def _on_open_settings(self) -> None:
        dlg = VTSettingsDialog(self)
        if dlg.exec_() == QDialog.Accepted:
            key_changed, theme_changed = dlg.save()
            if theme_changed:
                app = QApplication.instance()
                if app is not None:
                    qss = apply_theme(app, dlg.selected_theme)
                    self.setStyleSheet(qss)
                self.ring.update()
                if self._last_result.get("status") == "found":
                    self._render_engine_table()
            if key_changed:
                self._start_lookup(force_rescan=False)


def run_vt_check_gui(raw_paths: list[str]) -> int:
    """Launch up to MAX_VT_CHECK_FILES compact VirusTotal check windows."""
    files = filter_target_files(raw_paths, max_files=MAX_VT_CHECK_FILES)
    if not files:
        return 0

    app = QApplication.instance() or QApplication([])
    apply_theme(app)

    windows: list[VirusTotalMiniWindow] = []
    base_x, base_y = 140, 120
    for idx, fpath in enumerate(files):
        win = VirusTotalMiniWindow(fpath)
        win.move(base_x + idx * 42, base_y + idx * 42)
        win.show()
        windows.append(win)

    return app.exec_()


def run_send_to_samples_cli(raw_paths: list[str]) -> int:
    """Copy selected files (ignoring folders) into C:\\SandboxShare\\Samples with a brief confirmation."""
    files = filter_target_files(raw_paths, max_files=MAX_VT_CHECK_FILES)
    if not files:
        return 0

    copied: list[str] = []
    errors: list[str] = []
    for fpath in files:
        try:
            dest = copy_file_to_voidbox_samples(fpath)
            copied.append(dest.name)
        except Exception as exc:
            errors.append(f"{fpath.name}: {exc}")

    # Show quick themed confirmation toast/dialog when run from Explorer context menu
    if os.environ.get("QT_QPA_PLATFORM") != "offscreen":
        try:
            from PyQt5.QtWidgets import QMessageBox

            app = QApplication.instance() or QApplication([])
            apply_theme(app)
            msg = f"Copied {len(copied)} file(s) to C:\\SandboxShare\\Samples:\n" + "\n".join(f"- {n}" for n in copied)
            if errors:
                msg += "\n\nErrors:\n" + "\n".join(errors)
            box = QMessageBox()
            box.setWindowTitle("VoidBox Samples")
            box.setText(msg)
            icon = _load_window_icon()
            if icon is not None:
                box.setWindowIcon(icon)
            box.exec_()
        except Exception:
            pass
    return 0 if not errors else 1
