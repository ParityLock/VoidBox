"""Compact VirusTotal / Threat-Intel Lookup window for VoidBox.

Launched via `VoidBox.exe --vt-check <file1> [file2 ...]` (up to 5 files; directories
are ignored).
- With a free personal VirusTotal API v3 key (configured via the built-in Settings button):
  checks SHA-256 -> automatically uploads unknown files (<= 32 MB) -> polls live until done
  -> renders the detection ring (`X/Y`), updates the title to `(Filename) - VirusTotal | X/Y`,
  and expands the window to display the per-engine detection breakdown.
- Without an API key: computes local SHA-256 and offers 1-click buttons to open the clean
  VirusTotal upload page (`home/upload`), hash lookup (`gui/file/<sha256>`), MalwareBazaar,
  and Hybrid Analysis in an independent mini browser window.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
import time
from typing import Any, Callable, Optional
import urllib.error
import urllib.request
import uuid
import webbrowser

from PyQt5.QtCore import Qt, QRectF, QTimer, pyqtSignal
from PyQt5.QtGui import QColor, QFont, QIcon, QPainter, QPen
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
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
from voidbox.gui.theme import PALETTE, apply_theme

MAX_VT_CHECK_FILES = 15
_COMPACT_SIZE = (335, 285)
_EXPANDED_SIZE = (495, 495)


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


def _save_ui_settings(updates: dict[str, Any]) -> None:
    try:
        data = _load_ui_settings()
        data.update(updates)
        p = _ui_settings_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass


def load_vt_api_key() -> str:
    env_key = os.environ.get("VT_API_KEY", "").strip()
    if env_key:
        return env_key
    return str(_load_ui_settings().get("vt_api_key", "")).strip()


def save_vt_api_key(api_key: str) -> None:
    _save_ui_settings({"vt_api_key": api_key.strip()})


def load_vt_auto_expand() -> bool:
    val = _load_ui_settings().get("vt_auto_expand", True)
    return bool(val)


def save_vt_auto_expand(enabled: bool) -> None:
    _save_ui_settings({"vt_auto_expand": bool(enabled)})


def _extract_engine_detections(results_map: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return sorted list of (vendor, category, result_label) for malicious/suspicious engines."""
    hits: list[tuple[str, str, str]] = []
    for engine_name, entry in (results_map or {}).items():
        if not isinstance(entry, dict):
            continue
        cat = str(entry.get("category", "")).lower()
        if cat in ("malicious", "suspicious"):
            res = str(entry.get("result") or cat).strip()
            hits.append((str(engine_name), cat, res))
    hits.sort(key=lambda item: (0 if item[1] == "malicious" else 1, item[0].lower()))
    return hits


def fetch_virustotal_summary(sha256: str, api_key: str, timeout: float = 8.0) -> dict[str, Any]:
    """Query VirusTotal API v3 by SHA-256 hash."""
    if not api_key.strip():
        return {
            "status": "no_key",
            "malicious": 0,
            "suspicious": 0,
            "total": 0,
            "detections": [],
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
        attrs = payload.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {}) or {}
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        undet = int(stats.get("undetected", 0))
        harmless = int(stats.get("harmless", 0))
        total = mal + susp + undet + harmless
        detections = _extract_engine_detections(attrs.get("last_analysis_results", {}) or {})
        return {
            "status": "found",
            "malicious": mal,
            "suspicious": susp,
            "total": total,
            "detections": detections,
            "meaningful_name": str(attrs.get("meaningful_name") or ""),
            "message": f"{mal} / {total} detections",
        }
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"status": "not_found", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "message": "Not in VT DB"}
        if exc.code in (401, 403):
            return {"status": "unauthorized", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "message": "Invalid API key"}
        if exc.code == 429:
            return {"status": "rate_limited", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "message": "API quota limit"}
        return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "message": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "message": str(exc)[:60]}


def upload_file_to_virustotal(file_path: Path, api_key: str, timeout: float = 30.0) -> dict[str, Any]:
    """Upload a file (<= 32 MB) to VirusTotal API v3 and return analysis_id."""
    max_direct_bytes = 32 * 1024 * 1024
    try:
        size = file_path.stat().st_size
        if size > max_direct_bytes:
            return {"status": "error", "detections": [], "message": "File > 32 MB (use Upload on VT)"}
        file_bytes = file_path.read_bytes()
    except Exception as exc:
        return {"status": "error", "detections": [], "message": f"Read error: {str(exc)[:40]}"}

    boundary = f"----VoidBoxVT{uuid.uuid4().hex}"
    safe_name = file_path.name.replace('"', "_")
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + file_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

    req = urllib.request.Request(
        "https://www.virustotal.com/api/v3/files",
        data=body,
        headers={
            "x-apikey": api_key.strip(),
            "Accept": "application/json",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "User-Agent": "VoidBox-HashCheck/1.3",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        analysis_id = str(payload.get("data", {}).get("id", "")).strip()
        if not analysis_id:
            return {"status": "error", "detections": [], "message": "Upload failed (no analysis ID)"}
        return {"status": "queued", "analysis_id": analysis_id}
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return {"status": "unauthorized", "detections": [], "message": "Invalid API key"}
        if exc.code == 429:
            return {"status": "rate_limited", "detections": [], "message": "API quota limit"}
        return {"status": "error", "detections": [], "message": f"Upload HTTP {exc.code}"}
    except Exception as exc:
        return {"status": "error", "detections": [], "message": f"Upload error: {str(exc)[:40]}"}


def poll_virustotal_analysis(
    analysis_id: str,
    api_key: str,
    max_wait_s: float = 90.0,
    poll_interval_s: float = 3.0,
    on_progress: Optional[Callable[[str], None]] = None,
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
                stats = attrs.get("stats", {}) or {}
                mal = int(stats.get("malicious", 0))
                susp = int(stats.get("suspicious", 0))
                undet = int(stats.get("undetected", 0))
                harmless = int(stats.get("harmless", 0))
                total = mal + susp + undet + harmless
                detections = _extract_engine_detections(attrs.get("results", {}) or {})
                return {
                    "status": "found",
                    "malicious": mal,
                    "suspicious": susp,
                    "total": total,
                    "detections": detections,
                    "message": f"{mal} / {total} detections",
                }
            if on_progress is not None:
                on_progress(f"Scanning on VirusTotal ({st or 'queued'})...")
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return {"status": "rate_limited", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "message": "API quota limit"}
            return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "message": f"Poll HTTP {exc.code}"}
        except Exception as exc:
            return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "message": str(exc)[:50]}
        time.sleep(poll_interval_s)
    return {"status": "timeout", "malicious": 0, "suspicious": 0, "total": 0, "detections": [], "message": "Still scanning on VT"}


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

        # FLASHW_ALL (0x3) | FLASHW_TIMERNOFG (0xC) = flash caption + taskbar until foreground
        info = FLASHWINFO(
            ctypes.sizeof(FLASHWINFO),
            wintypes.HWND(hwnd),
            0x00000003 | 0x0000000C,
            0,
            0,
        )
        ctypes.windll.user32.FlashWindowEx(ctypes.byref(info))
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
    """Inline settings dialog for VT API key and window auto-expand behavior."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("VoidBox VirusTotal Settings")
        self.setMinimumWidth(420)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        info = QLabel(
            "Enter your personal free VirusTotal API v3 key to enable automatic file upload, "
            "live detection ring scores, and per-engine vendor results directly inside this window "
            "(no CAPTCHA prompts)."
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

        self.chk_expand = QCheckBox("Expand window automatically to show AV engine results when scan finishes")
        self.chk_expand.setChecked(load_vt_auto_expand())
        layout.addWidget(self.chk_expand)

        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def save(self) -> None:
        save_vt_api_key(self.key_edit.text().strip())
        save_vt_auto_expand(self.chk_expand.isChecked())


class DetectionRingWidget(QWidget):
    """Compact circular detection score ring with smooth spinner animation while scanning."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumSize(108, 108)
        self.setMaximumSize(118, 118)
        self._malicious = 0
        self._total = 0
        self._label = "..."
        self._state = "loading"  # loading | found | no_key | error
        self._spin_angle = 90
        self._spin_timer = QTimer(self)
        self._spin_timer.setInterval(30)
        self._spin_timer.timeout.connect(self._on_spin_tick)
        self._spin_timer.start()

    def _on_spin_tick(self) -> None:
        self._spin_angle = (self._spin_angle - 8) % 360
        self.update()

    def set_result(self, state: str, malicious: int = 0, total: int = 0, label: str = "") -> None:
        self._state = state
        self._malicious = max(0, malicious)
        self._total = max(0, total)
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
        elif self._state in ("no_key", "loading"):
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
    """Compact check window that auto-expands with AV engine results when scan completes."""

    _result_ready = pyqtSignal(dict)
    _progress_update = pyqtSignal(str, str, str)

    def __init__(self, file_path: Path, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._file_path = file_path
        self._filename = file_path.name
        self._sha256 = ""
        self._urls: dict[str, str] = {}

        icon = _load_window_icon()
        if icon is not None:
            self.setWindowIcon(icon)

        self.setWindowTitle(f"{self._filename} - VirusTotal Check...")
        self.setMinimumSize(_COMPACT_SIZE[0], _COMPACT_SIZE[1])
        self.resize(_COMPACT_SIZE[0], _COMPACT_SIZE[1])

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(8)

        top_bar = QHBoxLayout()
        top_bar.setSpacing(6)

        self.name_label = QLabel(self._filename)
        self.name_label.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.name_label.setWordWrap(True)
        self.name_label.setStyleSheet("font-weight: 600; font-size: 10pt;")
        self.name_label.setToolTip(str(file_path))
        top_bar.addWidget(self.name_label, 1)

        self.btn_notify = QPushButton("Notify")
        self.btn_notify.setProperty("compact", True)
        self.btn_notify.setCheckable(True)
        self.btn_notify.setChecked(False)
        self.btn_notify.setToolTip("Flash taskbar orange when VirusTotal scan finishes")
        top_bar.addWidget(self.btn_notify)

        self.btn_pin = QPushButton("Pin")
        self.btn_pin.setProperty("compact", True)
        self.btn_pin.setCheckable(True)
        self.btn_pin.setChecked(False)
        self.btn_pin.setToolTip("Keep this window always on top")
        self.btn_pin.toggled.connect(self._on_pin_toggled)
        top_bar.addWidget(self.btn_pin)

        root.addLayout(top_bar)

        ring_row = QHBoxLayout()
        ring_row.addStretch(1)
        self.ring = DetectionRingWidget()
        ring_row.addWidget(self.ring)
        ring_row.addStretch(1)
        root.addLayout(ring_row)

        self.status_label = QLabel("Computing SHA-256...")
        self.status_label.setObjectName("MutedLabel")
        self.status_label.setAlignment(Qt.AlignCenter)
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)

        # Hidden while compact; shown automatically when scan results arrive
        self.results_table = QTableWidget(0, 2)
        self.results_table.setHorizontalHeaderLabels(["AV Engine", "Detection"])
        self.results_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.results_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.verticalHeader().setDefaultSectionSize(28)
        self.results_table.setMinimumHeight(115)
        self.results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.results_table.setVisible(False)
        root.addWidget(self.results_table, 1)

        primary_row = QHBoxLayout()
        primary_row.setSpacing(6)
        self.btn_open_vt = QPushButton("Open VirusTotal")
        self.btn_open_vt.setObjectName("PrimaryButton")
        self.btn_open_vt.setEnabled(False)
        self.btn_open_vt.clicked.connect(lambda: self._open_site("virustotal"))
        primary_row.addWidget(self.btn_open_vt, 1)

        self.btn_upload_vt = QPushButton("Upload Page")
        self.btn_upload_vt.setProperty("compact", True)
        self.btn_upload_vt.setToolTip("Open VirusTotal plain upload page to drop this file manually")
        self.btn_upload_vt.clicked.connect(lambda: self._open_site("virustotal_upload"))
        primary_row.addWidget(self.btn_upload_vt)
        root.addLayout(primary_row)

        extra_row = QHBoxLayout()
        extra_row.setSpacing(6)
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
        self.btn_settings.setToolTip("Configure free VirusTotal API key & auto-expand behavior")
        self.btn_settings.clicked.connect(self._on_open_settings)

        extra_row.addWidget(self.btn_mb, 1)
        extra_row.addWidget(self.btn_ha, 1)
        extra_row.addWidget(self.btn_settings, 1)
        root.addLayout(extra_row)

        self._result_ready.connect(self._apply_lookup_result)
        self._progress_update.connect(self._apply_progress)
        self._scan_started_at = time.monotonic()
        self._base_status_text = "Computing SHA-256..."
        self._elapsed_timer = QTimer(self)
        self._elapsed_timer.setInterval(1000)
        self._elapsed_timer.timeout.connect(self._on_elapsed_tick)
        self._start_lookup()

    def _on_elapsed_tick(self) -> None:
        secs = max(0, int(time.monotonic() - self._scan_started_at))
        self.status_label.setText(f"{self._base_status_text} ({secs}s)")

    def _apply_progress(self, title_suffix: str, ring_text: str, status_text: str) -> None:
        self.setWindowTitle(f"{self._filename} - {title_suffix}")
        self.ring.set_result("loading", label=ring_text)
        self._base_status_text = status_text
        secs = max(0, int(time.monotonic() - self._scan_started_at))
        self.status_label.setText(f"{status_text} ({secs}s)" if secs > 0 else status_text)
        if self._sha256:
            self._urls = build_lookup_urls(self._sha256)
            self.btn_open_vt.setEnabled(True)
            self.btn_mb.setEnabled(True)
            self.btn_ha.setEnabled(True)

    def _start_lookup(self) -> None:
        self.results_table.setVisible(False)
        self.results_table.setRowCount(0)
        self.resize(_COMPACT_SIZE[0], _COMPACT_SIZE[1])
        self.setWindowTitle(f"{self._filename} - VirusTotal Check...")
        self.ring.set_result("loading", label="...")
        self._scan_started_at = time.monotonic()
        self._base_status_text = "Computing SHA-256..."
        self._elapsed_timer.start()

        def _worker() -> None:
            try:
                sha = compute_file_sha256(self._file_path)
            except Exception as exc:
                self._result_ready.emit({"status": "error", "sha256": "", "detections": [], "message": f"Read error: {exc}"})
                return
            self._sha256 = sha

            api_key = load_vt_api_key()
            if not api_key:
                self._result_ready.emit(
                    {
                        "status": "no_key",
                        "sha256": sha,
                        "malicious": 0,
                        "total": 0,
                        "detections": [],
                        "message": "No API key set. Click Settings to add a free VT key for auto-upload, or use Upload Page.",
                    }
                )
                return

            self._progress_update.emit("VirusTotal Check...", "CHK", "Checking hash on VirusTotal...")
            res = fetch_virustotal_summary(sha, api_key)
            if res.get("status") == "rate_limited":
                self._progress_update.emit("VirusTotal Wait...", "WAIT", "VT rate limit (4/min) -- retrying...")
                time.sleep(16.0)
                res = fetch_virustotal_summary(sha, api_key)
            if res.get("status") == "not_found":
                self._progress_update.emit("VirusTotal Uploading...", "UP...", "New file -- uploading to VirusTotal...")
                up = upload_file_to_virustotal(self._file_path, api_key)
                if up.get("status") == "rate_limited":
                    self._progress_update.emit("VirusTotal Wait...", "WAIT", "VT rate limit (4/min) -- retrying upload...")
                    time.sleep(16.0)
                    up = upload_file_to_virustotal(self._file_path, api_key)
                if up.get("status") == "queued" and up.get("analysis_id"):
                    res = poll_virustotal_analysis(
                        str(up["analysis_id"]),
                        api_key,
                        on_progress=lambda msg: self._progress_update.emit("VirusTotal Scanning...", "SCAN", msg),
                    )
                else:
                    res = up
            res["sha256"] = sha
            self._result_ready.emit(res)

        threading.Thread(target=_worker, name="VoidBox-VTCheck", daemon=True).start()

    def _populate_results_table(self, detections: list[tuple[str, str, str]], total: int) -> None:
        self.results_table.setRowCount(0)
        if detections:
            self.results_table.setRowCount(len(detections))
            for r_idx, (vendor, cat, label) in enumerate(detections):
                v_item = QTableWidgetItem(vendor)
                d_item = QTableWidgetItem(label)
                color = QColor(PALETTE.get("danger", "#ef4444") if cat == "malicious" else PALETTE.get("warn", "#f59e0b"))
                d_item.setForeground(color)
                self.results_table.setItem(r_idx, 0, v_item)
                self.results_table.setItem(r_idx, 1, d_item)
        else:
            self.results_table.setRowCount(1)
            self.results_table.setItem(0, 0, QTableWidgetItem("All Engines"))
            ok_item = QTableWidgetItem(f"0 / {total} detections (Clean)")
            ok_item.setForeground(QColor(PALETTE.get("good", "#22c55e")))
            self.results_table.setItem(0, 1, ok_item)

        if load_vt_auto_expand():
            self.results_table.setVisible(True)
            self.resize(_EXPANDED_SIZE[0], _EXPANDED_SIZE[1])

    def _apply_lookup_result(self, res: dict[str, Any]) -> None:
        self._elapsed_timer.stop()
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
        detections = list(res.get("detections") or [])

        if status == "found":
            self.setWindowTitle(f"{self._filename} - VirusTotal | {mal}/{total}")
            self.ring.set_result("found", malicious=mal, total=total, label=f"{mal}/{total}")
            self.status_label.setText(f"SHA256: {self._sha256[:16]}... | {msg}")
            self._populate_results_table(detections, total)
            if self.btn_notify.isChecked():
                _flash_taskbar_orange(self)
        elif status == "no_key":
            self.setWindowTitle(f"{self._filename} - VirusTotal | Setup")
            self.ring.set_result("no_key", label="VT")
            self.status_label.setText(msg)
        elif status == "timeout":
            self.setWindowTitle(f"{self._filename} - VirusTotal | Scanning")
            self.ring.set_result("loading", label="SCAN")
            self.status_label.setText("Uploaded! Still scanning -- click Open VirusTotal")
            if self.btn_notify.isChecked():
                _flash_taskbar_orange(self)
        else:
            self.setWindowTitle(f"{self._filename} - VirusTotal | {msg}")
            self.ring.set_result("error", label="ERR")
            self.status_label.setText(msg or "Lookup failed")
            if self.btn_notify.isChecked():
                _flash_taskbar_orange(self)

    def _on_pin_toggled(self, pinned: bool) -> None:
        was_visible = self.isVisible()
        self.setWindowFlag(Qt.WindowStaysOnTopHint, bool(pinned))
        if was_visible:
            self.show()
            self.raise_()

    def _open_site(self, key: str) -> None:
        url = self._urls.get(key)
        if not url and key == "virustotal_upload":
            url = "https://www.virustotal.com/gui/home/upload"
        if url:
            open_url_in_mini_browser(url)

    def _on_open_settings(self) -> None:
        dlg = VTSettingsDialog(self)
        if dlg.exec_() == QDialog.Accepted:
            dlg.save()
            self._start_lookup()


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
