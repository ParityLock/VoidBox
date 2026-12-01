"""Compact VirusTotal / Threat-Intel Hash Lookup mini-window for VoidBox.

Launched via `VoidBox.exe --vt-check <file1> [file2 ...]` (up to 5 files; directories
are ignored). Computes local SHA-256 without uploading files. When an optional user
VirusTotal API key is configured, queries VT API v3 and renders a detection ring
(e.g. `2 / 70`). Always provides one-click lookup buttons for VirusTotal,
MalwareBazaar, and Hybrid Analysis in an independent mini browser window.
"""

from __future__ import annotations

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

from PyQt5.QtCore import Qt, QRectF, pyqtSignal
from PyQt5.QtGui import QColor, QFont, QPainter, QPen
from PyQt5.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from voidbox.core.paths import get_writable_data_dir
from voidbox.gui.theme import PALETTE, apply_theme

MAX_VT_CHECK_FILES = 5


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
        "malwarebazaar": f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{clean}",
        "hybrid_analysis": f"https://www.hybrid-analysis.com/search?query={clean}",
    }


def _ui_settings_path() -> Path:
    return get_writable_data_dir() / "ui_settings.json"


def load_vt_api_key() -> str:
    env_key = os.environ.get("VT_API_KEY", "").strip()
    if env_key:
        return env_key
    try:
        p = _ui_settings_path()
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return str(data.get("vt_api_key", "")).strip()
    except Exception:
        pass
    return ""


def save_vt_api_key(api_key: str) -> None:
    try:
        p = _ui_settings_path()
        data: dict[str, Any] = {}
        if p.is_file():
            try:
                loaded = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                data = {}
        data["vt_api_key"] = api_key.strip()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass


def fetch_virustotal_summary(sha256: str, api_key: str, timeout: float = 8.0) -> dict[str, Any]:
    """Query VirusTotal API v3 by SHA-256 hash only (never uploads the binary)."""
    if not api_key.strip():
        return {"status": "no_key", "malicious": 0, "suspicious": 0, "total": 0, "message": "Hash ready (no API key)"}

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
        return {
            "status": "found",
            "malicious": mal,
            "suspicious": susp,
            "total": total,
            "meaningful_name": str(attrs.get("meaningful_name") or ""),
            "message": f"{mal} / {total} detections",
        }
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"status": "not_found", "malicious": 0, "suspicious": 0, "total": 0, "message": "Not in VT DB"}
        if exc.code in (401, 403):
            return {"status": "unauthorized", "malicious": 0, "suspicious": 0, "total": 0, "message": "Invalid API key"}
        if exc.code == 429:
            return {"status": "rate_limited", "malicious": 0, "suspicious": 0, "total": 0, "message": "API quota limit"}
        return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "message": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "message": str(exc)[:60]}


def upload_file_to_virustotal(file_path: Path, api_key: str, timeout: float = 30.0) -> dict[str, Any]:
    """Upload a file (<= 32 MB) to VirusTotal API v3 and return analysis_id."""
    max_direct_bytes = 32 * 1024 * 1024
    try:
        size = file_path.stat().st_size
        if size > max_direct_bytes:
            return {"status": "error", "message": "File > 32 MB (upload via browser)"}
        file_bytes = file_path.read_bytes()
    except Exception as exc:
        return {"status": "error", "message": f"Read error: {str(exc)[:40]}"}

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
            return {"status": "error", "message": "Upload failed (no analysis ID)"}
        return {"status": "queued", "analysis_id": analysis_id}
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return {"status": "unauthorized", "message": "Invalid API key"}
        if exc.code == 429:
            return {"status": "rate_limited", "message": "API quota limit"}
        return {"status": "error", "message": f"Upload HTTP {exc.code}"}
    except Exception as exc:
        return {"status": "error", "message": f"Upload error: {str(exc)[:40]}"}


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
                return {
                    "status": "found",
                    "malicious": mal,
                    "suspicious": susp,
                    "total": total,
                    "message": f"{mal} / {total} detections",
                }
            if on_progress is not None:
                on_progress(f"Scanning ({st or 'queued'})...")
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                return {"status": "rate_limited", "malicious": 0, "suspicious": 0, "total": 0, "message": "API quota limit"}
            return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "message": f"Poll HTTP {exc.code}"}
        except Exception as exc:
            return {"status": "error", "malicious": 0, "suspicious": 0, "total": 0, "message": str(exc)[:50]}
        time.sleep(poll_interval_s)
    return {"status": "timeout", "malicious": 0, "suspicious": 0, "total": 0, "message": "Still scanning on VT"}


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
                [browser, f"--app={url}", "--window-size=920,700"],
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


class DetectionRingWidget(QWidget):
    """Compact circular detection score ring (VirusTotal-style)."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumSize(104, 104)
        self.setMaximumSize(124, 124)
        self._malicious = 0
        self._total = 0
        self._label = "..."
        self._state = "loading"  # loading | found | no_key | not_found | error

    def set_result(self, state: str, malicious: int = 0, total: int = 0, label: str = "") -> None:
        self._state = state
        self._malicious = max(0, malicious)
        self._total = max(0, total)
        self._label = label or (f"{self._malicious}/{self._total}" if state == "found" else state.upper())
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
        elif self._state == "no_key":
            ring_color = QColor(PALETTE.get("accent", "#3b82f6"))
        else:
            ring_color = QColor(PALETTE.get("muted", "#8b95a7"))

        track_pen = QPen(track_color, 7.0)
        track_pen.setCapStyle(Qt.RoundCap)
        painter.setPen(track_pen)
        painter.drawEllipse(rect)

        if self._state == "found":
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
        font = QFont("Consolas", 12, QFont.Bold)
        painter.setFont(font)
        painter.drawText(rect, Qt.AlignCenter, self._label)
        painter.end()


class VirusTotalMiniWindow(QWidget):
    """Small standalone check window: checks hash, auto-uploads new files to VT, shows ring score."""

    _result_ready = pyqtSignal(dict)
    _progress_update = pyqtSignal(str, str)

    def __init__(self, file_path: Path, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._file_path = file_path
        self._filename = file_path.name
        self._sha256 = ""
        self._urls: dict[str, str] = {}
        self._auto_opened_browser = False

        self.setWindowTitle(f"{self._filename} - VirusTotal Check...")
        self.setMinimumSize(270, 255)
        self.resize(285, 265)

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(8)

        self.name_label = QLabel(self._filename)
        self.name_label.setAlignment(Qt.AlignCenter)
        self.name_label.setStyleSheet("font-weight: 600; font-size: 10pt;")
        self.name_label.setToolTip(str(file_path))
        root.addWidget(self.name_label)

        ring_row = QHBoxLayout()
        ring_row.addStretch(1)
        self.ring = DetectionRingWidget()
        ring_row.addWidget(self.ring)
        ring_row.addStretch(1)
        root.addLayout(ring_row)

        self.status_label = QLabel("Computing SHA-256...")
        self.status_label.setObjectName("MutedLabel")
        self.status_label.setAlignment(Qt.AlignCenter)
        root.addWidget(self.status_label)

        self.btn_open_vt = QPushButton("Open VirusTotal")
        self.btn_open_vt.setObjectName("PrimaryButton")
        self.btn_open_vt.setEnabled(False)
        self.btn_open_vt.clicked.connect(lambda: self._open_site("virustotal"))
        root.addWidget(self.btn_open_vt)

        extra_row = QHBoxLayout()
        extra_row.setSpacing(6)
        self.btn_mb = QPushButton("MalwareBazaar")
        self.btn_mb.setProperty("compact", True)
        self.btn_mb.setEnabled(False)
        self.btn_mb.clicked.connect(lambda: self._open_site("malwarebazaar"))

        self.btn_ha = QPushButton("Hybrid")
        self.btn_ha.setProperty("compact", True)
        self.btn_ha.setEnabled(False)
        self.btn_ha.clicked.connect(lambda: self._open_site("hybrid_analysis"))

        self.btn_key = QPushButton("API Key")
        self.btn_key.setProperty("compact", True)
        self.btn_key.setToolTip("Set free VirusTotal API v3 key for automatic file upload & inline ring score")
        self.btn_key.clicked.connect(self._on_set_api_key)

        extra_row.addWidget(self.btn_mb, 1)
        extra_row.addWidget(self.btn_ha, 1)
        extra_row.addWidget(self.btn_key)
        root.addLayout(extra_row)

        self._result_ready.connect(self._apply_lookup_result)
        self._progress_update.connect(self._apply_progress)
        self._start_lookup()

    def _apply_progress(self, ring_text: str, status_text: str) -> None:
        self.ring.set_result("loading", label=ring_text)
        self.status_label.setText(status_text)

    def _start_lookup(self) -> None:
        self.setWindowTitle(f"{self._filename} - VirusTotal Check...")
        self.ring.set_result("loading", label="...")

        def _worker() -> None:
            try:
                sha = compute_file_sha256(self._file_path)
            except Exception as exc:
                self._result_ready.emit({"status": "error", "sha256": "", "message": f"Read error: {exc}"})
                return

            api_key = load_vt_api_key()
            if not api_key:
                self._result_ready.emit(
                    {
                        "status": "no_key",
                        "sha256": sha,
                        "malicious": 0,
                        "total": 0,
                        "message": "Opened VT in browser (set API Key for inline upload)",
                    }
                )
                return

            self._progress_update.emit("CHK", "Checking hash on VirusTotal...")
            res = fetch_virustotal_summary(sha, api_key)
            if res.get("status") == "not_found":
                self._progress_update.emit("UP...", "New file -- uploading to VirusTotal...")
                up = upload_file_to_virustotal(self._file_path, api_key)
                if up.get("status") == "queued" and up.get("analysis_id"):
                    res = poll_virustotal_analysis(
                        str(up["analysis_id"]),
                        api_key,
                        on_progress=lambda msg: self._progress_update.emit("SCAN", msg),
                    )
                else:
                    res = up
            res["sha256"] = sha
            self._result_ready.emit(res)

        threading.Thread(target=_worker, name="VoidBox-VTCheck", daemon=True).start()

    def _apply_lookup_result(self, res: dict[str, Any]) -> None:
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

        if status == "found":
            self.setWindowTitle(f"{self._filename} - VirusTotal | {mal}/{total}")
            self.ring.set_result("found", malicious=mal, total=total, label=f"{mal}/{total}")
            self.status_label.setText(f"SHA256: {self._sha256[:16]}... | {msg}")
        elif status == "no_key":
            self.setWindowTitle(f"{self._filename} - VirusTotal | Browser")
            self.ring.set_result("no_key", label="VT")
            self.status_label.setText("Opened VirusTotal (set API Key for auto-upload)")
            if not self._auto_opened_browser and has_hash and os.environ.get("QT_QPA_PLATFORM") != "offscreen":
                self._auto_opened_browser = True
                self._open_site("virustotal")
        elif status == "timeout":
            self.setWindowTitle(f"{self._filename} - VirusTotal | Scanning")
            self.ring.set_result("loading", label="SCAN")
            self.status_label.setText("Uploaded! Still scanning -- click Open VirusTotal")
        else:
            self.setWindowTitle(f"{self._filename} - VirusTotal | {msg}")
            self.ring.set_result("error", label="ERR")
            self.status_label.setText(msg or "Lookup failed")

    def _open_site(self, key: str) -> None:
        url = self._urls.get(key)
        if url:
            open_url_in_mini_browser(url)

    def _on_set_api_key(self) -> None:
        current = load_vt_api_key()
        key, ok = QInputDialog.getText(
            self,
            "VirusTotal API Key",
            "Enter your personal free VirusTotal API v3 key (stored locally in ui_settings.json):",
            QLineEdit.PasswordEchoOnEdit,
            current,
        )
        if ok:
            save_vt_api_key(key)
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
        win.move(base_x + idx * 38, base_y + idx * 38)
        win.show()
        windows.append(win)

    return app.exec_()
