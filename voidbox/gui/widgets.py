"""Reusable PyQt5 widgets and dialogs for VoidBox."""

from __future__ import annotations

import base64
from dataclasses import fields, is_dataclass
import importlib
import inspect
import os
from pathlib import Path
import re
import shutil
from typing import Any, Optional
from xml.sax.saxutils import escape as xml_escape

from PyQt5.QtCore import QEvent, QSize, Qt
from PyQt5.QtGui import QColor, QFont, QFontMetrics
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from voidbox.core.models import HeuristicRule, VerdictStatus
from voidbox.core.paths import find_built_exe_path
from voidbox.gui.theme import BADGE_STYLES, PALETTE, VERDICT_BADGES, VERDICT_COLORS


def format_elapsed_ms(elapsed_ms: float) -> str:
    """Format elapsed milliseconds as MM:SS.mmm (or HH:MM:SS.mmm)."""
    total_ms = max(0, int(round(elapsed_ms)))
    ms = total_ms % 1000
    total_s = total_ms // 1000
    secs = total_s % 60
    mins = (total_s // 60) % 60
    hours = total_s // 3600
    if hours > 0:
        return f"{hours:02d}:{mins:02d}:{secs:02d}.{ms:03d}"
    return f"{mins:02d}:{secs:02d}.{ms:03d}"


def format_countdown(remaining_s: Optional[float]) -> str:
    """Format remaining timeout seconds cleanly, or '--' when unlimited/idle."""
    if remaining_s is None:
        return "--"
    secs = max(0.0, float(remaining_s))
    if secs < 10.0:
        return f"{secs:0.1f}s"
    whole = int(round(secs))
    mins, rem = divmod(whole, 60)
    hours, mins = divmod(mins, 60)
    if hours > 0:
        return f"{hours:02d}:{mins:02d}:{rem:02d}"
    return f"{mins:02d}:{rem:02d}"


def _coerce_verdict(verdict: Any) -> VerdictStatus:
    if isinstance(verdict, VerdictStatus):
        return verdict
    try:
        return VerdictStatus(str(verdict).upper())
    except Exception:
        return VerdictStatus.IDLE


def _text_width(widget: QWidget, text: str, font: Optional[QFont] = None) -> int:
    """Pixel width of text in the widget's (or given) font; High-DPI safe."""
    return QFontMetrics(font or widget.font()).horizontalAdvance(text)


def _text_box_height(edit: QPlainTextEdit, lines: int) -> int:
    """Height for a text box showing N lines in its current font (+ frame/doc margins/QSS padding)."""
    fm = QFontMetrics(edit.font())
    doc_margin = int(edit.document().documentMargin()) * 2
    return fm.lineSpacing() * lines + doc_margin + edit.frameWidth() * 2 + 12


class ElidedLabel(QLabel):
    """Single-line label for long paths/status text. Elides to the available width (never forces the
    window wider); the full text is always available as tooltip and via fullText()."""

    def __init__(
        self, text: str = "", mode: Qt.TextElideMode = Qt.ElideRight, parent: Optional[QWidget] = None
    ) -> None:
        super().__init__(parent)
        self._full_text = ""
        self._mode = mode
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
        self.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.setText(text)

    def fullText(self) -> str:
        return self._full_text

    def setText(self, text: str) -> None:  # noqa: N802 (Qt naming)
        self._full_text = text or ""
        self.setToolTip(self._full_text)
        self._refresh()
        self.updateGeometry()

    def _refresh(self) -> None:
        width = self.contentsRect().width()
        if width <= 0:
            shown = self._full_text
        else:
            shown = QFontMetrics(self.font()).elidedText(self._full_text, self._mode, width)
        if super().text() != shown:
            super().setText(shown)

    def sizeHint(self) -> QSize:
        m = self.contentsMargins()
        h = super().sizeHint().height()
        return QSize(_text_width(self, self._full_text) + m.left() + m.right() + 4, h)

    def minimumSizeHint(self) -> QSize:
        m = self.contentsMargins()
        return QSize(_text_width(self, "...") + m.left() + m.right() + 4, super().minimumSizeHint().height())

    def resizeEvent(self, event: Any) -> None:
        super().resizeEvent(event)
        self._refresh()

    def changeEvent(self, event: Any) -> None:
        super().changeEvent(event)
        if event.type() in (QEvent.FontChange, QEvent.StyleChange):
            self._refresh()


_BADGE_QSS = (
    "background-color: {bg}; color: {fg}; border: 1px solid {border}; "
    "padding: 3px 8px; border-radius: 4px;"
)


class VerdictBanner(QFrame):
    """Prominent status banner displaying verdict pill, score, timers, environment badges, and cause."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setObjectName("VerdictBanner")
        self.setFrameShape(QFrame.StyledPanel)
        # Minimum vertical: never shorter than its contents (wrapped reason text), may grow.
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Minimum)

        root = QVBoxLayout(self)
        root.setContentsMargins(10, 5, 10, 5)
        root.setSpacing(4)

        top_row = QHBoxLayout()
        top_row.setSpacing(8)

        badge_font = QFont("Consolas", 9, QFont.DemiBold)

        self.verdict_pill = QLabel("[IDLE]")
        self.verdict_pill.setAlignment(Qt.AlignCenter)
        self.verdict_pill.setFont(QFont("Consolas", 10, QFont.Bold))
        self.verdict_pill.setToolTip("Current analysis verdict")

        self.frozen_pill = QLabel("[FROZEN]")
        self.frozen_pill.setObjectName("StatusBadge")
        self.frozen_pill.setFont(badge_font)
        self.frozen_pill.setAlignment(Qt.AlignCenter)
        self.frozen_pill.setStyleSheet(_BADGE_QSS.format(bg="#451a03", fg="#fcd34d", border="#f59e0b"))
        self.frozen_pill.setToolTip("Target process tree is suspended (frozen) for inspection")
        self.frozen_pill.setVisible(False)

        self.fakenet_pill = QLabel("[FAKE NET: ARMED]")
        self.fakenet_pill.setObjectName("StatusBadge")
        self.fakenet_pill.setFont(badge_font)
        self.fakenet_pill.setAlignment(Qt.AlignCenter)
        self.fakenet_pill.setStyleSheet(_BADGE_QSS.format(bg="#052e16", fg="#86efac", border="#22c55e"))
        self.fakenet_pill.setToolTip("Simulated Fake Internet decoy status")
        self.fakenet_pill.setVisible(False)

        self.score_label = QLabel("Score: 0")
        self.score_label.setFont(QFont("Consolas", 9, QFont.Bold))
        self.score_label.setToolTip("Cumulative heuristic risk score (higher = more dangerous)")

        self.elapsed_label = QLabel("Elapsed: 00:00.000")
        self.elapsed_label.setFont(QFont("Consolas", 9))
        self.elapsed_label.setToolTip("Time since the analysis started")

        self.countdown_label = QLabel("Countdown: --")
        self.countdown_label.setFont(QFont("Consolas", 9))
        self.countdown_label.setToolTip("Time left before the analysis timeout ends the run")

        self.admin_badge = QLabel("[NON-ADMIN]")
        self.admin_badge.setObjectName("StatusBadge")
        self.admin_badge.setFont(badge_font)
        self.admin_badge.setAlignment(Qt.AlignCenter)
        self.admin_badge.setToolTip(
            "Privilege level of VoidBox. Some monitors (ETW, firewall) need Administrator rights."
        )

        self.sandbox_badge = QLabel("[HOST]")
        self.sandbox_badge.setObjectName("StatusBadge")
        self.sandbox_badge.setFont(badge_font)
        self.sandbox_badge.setAlignment(Qt.AlignCenter)
        self.sandbox_badge.setToolTip(
            "SANDBOX = running inside Windows Sandbox; HOST = running on the real machine"
        )

        for lbl in (
            self.verdict_pill,
            self.frozen_pill,
            self.fakenet_pill,
            self.score_label,
            self.elapsed_label,
            self.countdown_label,
            self.admin_badge,
            self.sandbox_badge,
        ):
            lbl.setSizePolicy(QSizePolicy.Minimum, QSizePolicy.Fixed)

        top_row.addWidget(self.verdict_pill)
        top_row.addWidget(self.frozen_pill)
        top_row.addWidget(self.fakenet_pill)
        top_row.addWidget(self.score_label)
        top_row.addWidget(self.elapsed_label)
        top_row.addWidget(self.countdown_label)
        top_row.addStretch(1)
        top_row.addWidget(self.admin_badge)
        top_row.addWidget(self.sandbox_badge)

        self.reason_label = QLabel(
            "Idle. Choose a target executable/script or Win+R command and click START ANALYSIS."
        )
        self.reason_label.setWordWrap(True)
        self.reason_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.reason_label.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Minimum)
        self.reason_label.setToolTip("Why the current verdict was reached")
        reason_font = QFont("Segoe UI", 9, QFont.DemiBold)
        self.reason_label.setFont(reason_font)

        self.evidence_label = QLabel("")
        self.evidence_label.setFont(QFont("Consolas", 8))
        self.evidence_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.evidence_label.setSizePolicy(QSizePolicy.Minimum, QSizePolicy.Fixed)
        self.evidence_label.setToolTip("Breakdown of actual detections contributing to the verdict")
        self.evidence_label.setVisible(False)

        reason_row = QHBoxLayout()
        reason_row.setContentsMargins(0, 0, 0, 0)
        reason_row.setSpacing(10)
        reason_row.addWidget(self.reason_label, 1)
        reason_row.addWidget(self.evidence_label)

        root.addLayout(top_row)
        root.addLayout(reason_row)

        self._last_state: Optional[dict[str, Any]] = None
        self.update_state(
            verdict=VerdictStatus.IDLE,
            score=0,
            reason="Idle. Choose a target executable/script or Win+R command and click START ANALYSIS.",
            elapsed_ms=0.0,
            remaining_s=None,
            is_admin=False,
            is_sandbox=False,
            frozen=False,
        )

    def refresh_theme(self) -> None:
        if self._last_state is not None:
            self.update_state(**self._last_state)

    def update_state(
        self,
        verdict: VerdictStatus,
        score: int,
        reason: str,
        elapsed_ms: float,
        remaining_s: Optional[float],
        is_admin: bool,
        is_sandbox: bool,
        frozen: bool = False,
        fake_net_active: bool = False,
        fake_net_fooled: int = 0,
        evidence_summary: str = "",
    ) -> None:
        self._last_state = {
            "verdict": verdict,
            "score": score,
            "reason": reason,
            "elapsed_ms": elapsed_ms,
            "remaining_s": remaining_s,
            "is_admin": is_admin,
            "is_sandbox": is_sandbox,
            "frozen": frozen,
            "fake_net_active": fake_net_active,
            "fake_net_fooled": fake_net_fooled,
            "evidence_summary": evidence_summary,
        }
        v_status = _coerce_verdict(verdict)
        bg_hex, border_hex, text_hex = VERDICT_COLORS.get(
            v_status, VERDICT_COLORS[VerdictStatus.IDLE]
        )
        badge_text = VERDICT_BADGES.get(v_status, f"[{v_status.value}]")

        self.setStyleSheet(
            f"QFrame#VerdictBanner {{ background-color: {bg_hex}; "
            f"border: 2px solid {border_hex}; border-radius: 6px; }}"
        )
        self.verdict_pill.setText(badge_text)
        self.verdict_pill.setStyleSheet(
            f"background-color: {PALETTE.get('pill_bg', '#0b0f17')}; color: {text_hex}; "
            f"border: 1px solid {border_hex}; border-radius: 4px; "
            f"padding: 5px 12px;"
        )

        f_bg, f_fg, f_bd = BADGE_STYLES.get("frozen", ("#451a03", "#fcd34d", "#f59e0b"))
        self.frozen_pill.setStyleSheet(_BADGE_QSS.format(bg=f_bg, fg=f_fg, border=f_bd))
        self.frozen_pill.setVisible(bool(frozen))

        if fake_net_fooled > 0:
            self.fakenet_pill.setText(f"[FAKE NET: FOOLED {fake_net_fooled}]")
            self.fakenet_pill.setStyleSheet(_BADGE_QSS.format(bg="#1f2937", fg="#d1d5db", border="#4b5563"))
            self.fakenet_pill.setToolTip(
                f"FakeNet decoy served 200 OK responses to {fake_net_fooled} intercepted request(s)."
            )
            self.fakenet_pill.setVisible(True)
        elif fake_net_active:
            self.fakenet_pill.setText("[FAKE NET: ARMED]")
            self.fakenet_pill.setStyleSheet(_BADGE_QSS.format(bg="#1f2937", fg="#9ca3af", border="#4b5563"))
            self.fakenet_pill.setToolTip(
                "Simulated Fake Internet decoy is listening locally on 127.0.0.1."
            )
            self.fakenet_pill.setVisible(True)
        else:
            self.fakenet_pill.setVisible(False)
        self.score_label.setText(f"Score: {score}")
        self.score_label.setStyleSheet(f"color: {text_hex};")

        self.elapsed_label.setText(f"Elapsed: {format_elapsed_ms(elapsed_ms)}")
        self.elapsed_label.setStyleSheet(f"color: {PALETTE.get('elapsed_fg', '#e5e7eb')};")

        self.countdown_label.setText(f"Countdown: {format_countdown(remaining_s)}")
        cd_color = (
            PALETTE.get("countdown_fg", "#93c5fd")
            if remaining_s is not None
            else PALETTE.get("countdown_idle_fg", "#9ca3af")
        )
        self.countdown_label.setStyleSheet(f"color: {cd_color};")

        if is_admin:
            self.admin_badge.setText("[ADMIN]")
            a_bg, a_fg, a_bd = BADGE_STYLES.get("admin_on", ("#052e16", "#86efac", "#22c55e"))
            self.admin_badge.setStyleSheet(_BADGE_QSS.format(bg=a_bg, fg=a_fg, border=a_bd))
        else:
            self.admin_badge.setText("[NON-ADMIN]")
            a_bg, a_fg, a_bd = BADGE_STYLES.get("admin_off", ("#241906", "#fcd34d", "#f59e0b"))
            self.admin_badge.setStyleSheet(_BADGE_QSS.format(bg=a_bg, fg=a_fg, border=a_bd))

        if is_sandbox:
            self.sandbox_badge.setText("[SANDBOX]")
            s_bg, s_fg, s_bd = BADGE_STYLES.get("sandbox_on", ("#082f49", "#7dd3fc", "#38bdf8"))
            self.sandbox_badge.setStyleSheet(_BADGE_QSS.format(bg=s_bg, fg=s_fg, border=s_bd))
        else:
            self.sandbox_badge.setText("[HOST]")
            s_bg, s_fg, s_bd = BADGE_STYLES.get("sandbox_off", ("#1f2937", "#d1d5db", "#4b5563"))
            self.sandbox_badge.setStyleSheet(_BADGE_QSS.format(bg=s_bg, fg=s_fg, border=s_bd))

        clean_reason = reason.strip() if reason else f"Verdict status: {v_status.value}"
        self.reason_label.setText(clean_reason)
        self.reason_label.setStyleSheet(f"color: {text_hex};")

        ev_txt = (evidence_summary or "").strip()
        if ev_txt:
            self.evidence_label.setText(ev_txt)
            self.evidence_label.setStyleSheet(f"color: {PALETTE.get('muted', '#9ca3af')};")
            self.evidence_label.setVisible(True)
        else:
            self.evidence_label.setVisible(False)


def _fallback_deobfuscate_winr(command: str) -> dict[str, Any]:
    """Lightweight stdlib fallback parser when voidbox.core.winr_deobfuscator is unavailable."""
    raw = command.strip()
    normalized = re.sub(r"\^([A-Za-z0-9:/\\.\-_&|%])", r"\1", raw)
    normalized = re.sub(r"\s+", " ", normalized).strip()

    decoded_b64: list[str] = []
    b64_candidates = re.findall(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])", normalized)
    for blob in b64_candidates:
        padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
        except Exception:
            continue
        text = ""
        if b"\x00" in raw_bytes:
            try:
                text = raw_bytes.decode("utf-16-le", errors="strict")
            except Exception:
                text = ""
        if not text:
            try:
                text = raw_bytes.decode("utf-8", errors="strict")
            except Exception:
                continue
        printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
        if text.strip() and printable / max(1, len(text)) >= 0.8:
            decoded_b64.append(text.strip())

    combined_text = "\n".join([normalized, *decoded_b64])
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>`]+", combined_text, flags=re.IGNORECASE)))
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", combined_text)))

    known_lolbins = [
        "powershell.exe",
        "powershell",
        "pwsh.exe",
        "pwsh",
        "cmd.exe",
        "cmd",
        "mshta.exe",
        "mshta",
        "rundll32.exe",
        "rundll32",
        "regsvr32.exe",
        "regsvr32",
        "certutil.exe",
        "certutil",
        "bitsadmin.exe",
        "bitsadmin",
        "curl.exe",
        "curl",
        "wscript.exe",
        "wscript",
        "cscript.exe",
        "cscript",
        "msiexec.exe",
        "msiexec",
        "conhost.exe",
        "conhost",
        "forfiles.exe",
        "forfiles",
    ]
    lower_combined = combined_text.lower()
    lolbins = []
    for tool in known_lolbins:
        base_tool = tool.replace(".exe", "")
        if re.search(rf"\b{re.escape(tool)}\b", lower_combined) and base_tool not in [x.replace(".exe", "") for x in lolbins]:
            lolbins.append(tool)

    flags: list[str] = []
    flag_checks = [
        (r"(?i)-w\s+hidden|-windowstyle\s+hidden", "Hidden window execution flag"),
        (r"(?i)-enc(?:odedcommand)?\b", "Encoded PowerShell command argument"),
        (r"(?i)\b(iex|invoke-expression)\b", "Dynamic code execution (IEX / Invoke-Expression)"),
        (r"(?i)downloadstring|downloadfile|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod", "Remote payload download primitive"),
        (r"(?i)frombase64string", "Base64 memory decoding"),
        (r"\^", "Caret obfuscation characters in raw command"),
        (r"`", "PowerShell backtick obfuscation detected"),
    ]
    for pattern, label in flag_checks:
        target_str = raw if label.startswith("Caret") else combined_text
        if re.search(pattern, target_str):
            flags.append(label)

    return {
        "normalized_command": normalized,
        "decoded_base64": decoded_b64,
        "urls": urls,
        "ips": ips,
        "lolbins": lolbins,
        "static_flags": flags,
        "parser_mode": "builtin_fallback",
    }


def _to_dict_like(obj: Any) -> dict[str, Any]:
    if obj is None:
        return {}
    if isinstance(obj, dict):
        return obj
    if is_dataclass(obj):
        return {f.name: getattr(obj, f.name) for f in fields(obj)}
    if hasattr(obj, "to_dict"):
        try:
            res = obj.to_dict()
            if isinstance(res, dict):
                return res
        except Exception:
            pass
    return {k: getattr(obj, k) for k in dir(obj) if not k.startswith("_") and not callable(getattr(obj, k))}


class WinRDeobfuscatorPanel(QWidget):
    """Input and static deobfuscation preview panel for Win+R scam/dropper commands."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)

        input_row = QHBoxLayout()
        input_row.setSpacing(8)

        self.command_input = QPlainTextEdit()
        self.command_input.setObjectName("MonospaceView")
        self.command_input.setPlaceholderText(
            "Paste suspicious Win+R Run command (e.g., powershell -w hidden -enc ... or mshta https://...)"
        )
        self.command_input.setToolTip(
            "Paste the command a scam page asked you to run via Win+R. It is only parsed here, never executed."
        )
        self.command_input.setMinimumHeight(_text_box_height(self.command_input, 2))
        self.command_input.setMaximumHeight(_text_box_height(self.command_input, 3))
        self.command_input.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)

        btn_col = QVBoxLayout()
        btn_col.setSpacing(6)
        self.analyze_btn = QPushButton("Analyze")
        self.analyze_btn.setObjectName("PrimaryButton")
        self.analyze_btn.setProperty("role", "primary")
        self.analyze_btn.setToolTip(
            "Statically deobfuscate the command: normalize carets, decode Base64, extract URLs, IPs and LOLBins"
        )
        self.analyze_btn.clicked.connect(self.analyze_command)

        self.clear_btn = QPushButton("Clear")
        self.clear_btn.setToolTip("Clear the command and the preview")
        self.clear_btn.clicked.connect(self._on_clear_clicked)

        for btn in (self.analyze_btn, self.clear_btn):
            btn.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)

        btn_col.addWidget(self.analyze_btn)
        btn_col.addWidget(self.clear_btn)
        btn_col.addStretch(1)

        input_row.addWidget(self.command_input, 1)
        input_row.addLayout(btn_col)

        self.preview_edit = QPlainTextEdit()
        self.preview_edit.setObjectName("MonospaceView")
        self.preview_edit.setReadOnly(True)
        self.preview_edit.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.preview_edit.setMinimumHeight(_text_box_height(self.preview_edit, 2))
        self.preview_edit.setMaximumHeight(_text_box_height(self.preview_edit, 4))
        self.preview_edit.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.preview_edit.setToolTip("Result of the static deobfuscation (read-only)")
        self.preview_edit.setPlaceholderText(
            "Static deobfuscation preview (normalized command, decoded Base64, URLs, IPs, LOLBins, static flags)."
        )

        layout.addLayout(input_row)
        layout.addWidget(self.preview_edit)

    def sizeHint(self) -> QSize:
        mh = self.minimumSizeHint()
        return QSize(max(super().sizeHint().width(), mh.width()), mh.height())

    def get_command(self) -> str:
        return self.command_input.toPlainText().strip()

    def set_command(self, cmd: str) -> None:
        self.command_input.setPlainText(cmd or "")

    def _on_clear_clicked(self) -> None:
        self.command_input.clear()
        self.preview_edit.clear()

    def analyze_command(self) -> dict[str, Any]:
        cmd = self.get_command()
        if not cmd:
            self.preview_edit.setPlainText("[INFO] Enter a Win+R command above to analyze.")
            return {}

        result_obj: Any = None
        used_fallback = False
        for mod_name in ("voidbox.core.target_launcher", "voidbox.core.winr_deobfuscator"):
            try:
                mod = importlib.import_module(mod_name)
                fn = getattr(mod, "deobfuscate_winr_command", None)
                if callable(fn):
                    result_obj = fn(cmd)
                    break
            except Exception:
                continue

        if result_obj is None:
            used_fallback = True
            result_obj = _fallback_deobfuscate_winr(cmd)

        data = _to_dict_like(result_obj)
        self._render_preview(data, used_fallback=used_fallback)
        return data

    def _render_preview(self, data: dict[str, Any], used_fallback: bool = False) -> None:
        def _pick(keys: tuple[str, ...], default: Any = None) -> Any:
            for k in keys:
                if k in data and data[k] not in (None, ""):
                    return data[k]
            return default

        normalized = _pick(("normalized_command", "normalized", "cleaned_command", "command"), "")
        b64_list = _pick(
            ("decoded_b64", "decoded_base64", "base64_decoded", "decoded_payloads", "decoded_strings", "base64_payloads"),
            [],
        )
        urls = _pick(("urls", "extracted_urls"), [])
        ips = _pick(("ips", "extracted_ips", "ip_addresses"), [])
        lolbins = _pick(("lolbins", "detected_lolbins", "binaries"), [])
        flags = _pick(("static_flags", "flags", "indicators", "warnings", "findings"), [])

        def _fmt_seq(val: Any) -> str:
            if not val:
                return "(none)"
            if isinstance(val, (list, tuple, set)):
                items = [str(x) for x in val if str(x).strip()]
                return ", ".join(items) if items else "(none)"
            return str(val)

        lines = [
            f"Normalized Command : {normalized or '(none)'}",
            f"Decoded Base64     : {_fmt_seq(b64_list)}",
            f"URLs               : {_fmt_seq(urls)}",
            f"IPs                : {_fmt_seq(ips)}",
            f"LOLBins            : {_fmt_seq(lolbins)}",
            f"Static Flags       : {_fmt_seq(flags)}",
        ]
        if "is_obfuscated" in data:
            lines.append(f"Obfuscation Flag   : {bool(data['is_obfuscated'])}")
        risk = _pick(("risk_score", "score", "risk_level"), None)
        if risk is not None:
            lines.append(f"Static Risk        : {risk}")
        if used_fallback:
            lines.append("Parser             : built-in fallback (core deobfuscator not loaded)")

        self.preview_edit.setPlainText("\n".join(lines))


class RulesReferenceDialog(QDialog):
    """Dialog grouping VoidBox behavioral heuristic rules into GOOD, SUSPICIOUS, and DANGEROUS tabs."""

    def __init__(self, rules: list[HeuristicRule], parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("VoidBox Heuristic Rules & Behavioral Examples")
        self.resize(980, 620)
        self.setMinimumSize(640, 420)
        self._rules = list(rules or [])
        self._tables: list[QTableWidget] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        header = QLabel(
            "Reference catalog of heuristic detection rules grouped by behavioral classification tier."
        )
        header.setObjectName("MutedLabel")
        header.setWordWrap(True)
        layout.addWidget(header)

        search_row = QHBoxLayout()
        search_row.setSpacing(8)
        search_label = QLabel("Filter rules:")
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Search by rule ID, title, description, or example...")
        self.search_edit.setToolTip("Filter heuristic rules across all tabs by ID, title, description, or example")
        self.search_edit.textChanged.connect(self._apply_filter)
        search_row.addWidget(search_label)
        search_row.addWidget(self.search_edit, 1)
        layout.addLayout(search_row)

        self.tabs = QTabWidget()
        tab_bar = self.tabs.tabBar()
        tab_bar.setElideMode(Qt.ElideNone)
        tab_bar.setExpanding(False)
        tab_bar.setUsesScrollButtons(True)
        good_rules = [r for r in self._rules if _coerce_verdict(r.verdict_tier) == VerdictStatus.GOOD]
        susp_rules = [r for r in self._rules if _coerce_verdict(r.verdict_tier) == VerdictStatus.SUSPICIOUS]
        dang_rules = [
            r
            for r in self._rules
            if _coerce_verdict(r.verdict_tier) in (VerdictStatus.DANGEROUS, VerdictStatus.KILLED, VerdictStatus.IDLE)
        ]

        self.tabs.addTab(self._build_rules_table(good_rules, "#22c55e"), f"GOOD Examples ({len(good_rules)})")
        self.tabs.addTab(self._build_rules_table(susp_rules, "#f59e0b"), f"SUSPICIOUS Examples ({len(susp_rules)})")
        self.tabs.addTab(self._build_rules_table(dang_rules, "#ef4444"), f"DANGEROUS Examples ({len(dang_rules)})")

        layout.addWidget(self.tabs, 1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        btn_row.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        close_btn.setToolTip("Close the heuristic rules reference dialog")
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

    def _build_rules_table(self, rules: list[HeuristicRule], accent_hex: str) -> QTableWidget:
        table = QTableWidget(len(rules), 6)
        table.setHorizontalHeaderLabels(
            ["Rule ID", "MITRE ATT&CK", "Title", "Score Delta", "Description", "Example Behavior"]
        )
        table.setAlternatingRowColors(True)
        table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setWordWrap(True)
        table.verticalHeader().setVisible(False)

        header = table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.Stretch)
        header.setSectionResizeMode(5, QHeaderView.Stretch)

        for row, rule in enumerate(rules):
            delta_text = f"+{rule.score_delta}" if rule.score_delta > 0 else str(rule.score_delta)
            mitre_text = f"{rule.mitre_id} ({rule.mitre_tactic})" if rule.mitre_id and rule.mitre_tactic else (rule.mitre_id or "-")
            id_item = QTableWidgetItem(rule.rule_id)
            id_item.setForeground(QColor("#38bdf8"))
            mitre_item = QTableWidgetItem(mitre_text)
            if rule.mitre_id:
                mitre_item.setForeground(QColor("#7dd3fc"))
            title_item = QTableWidgetItem(rule.title)
            delta_item = QTableWidgetItem(delta_text)
            delta_item.setForeground(QColor(accent_hex))
            delta_item.setTextAlignment(Qt.AlignCenter)
            desc_item = QTableWidgetItem(rule.description)
            ex_item = QTableWidgetItem(rule.example)

            table.setItem(row, 0, id_item)
            table.setItem(row, 1, mitre_item)
            table.setItem(row, 2, title_item)
            table.setItem(row, 3, delta_item)
            table.setItem(row, 4, desc_item)
            table.setItem(row, 5, ex_item)

        table.resizeRowsToContents()
        self._tables.append(table)
        return table

    def _apply_filter(self, text: str) -> None:
        needle = text.strip().lower()
        for table in self._tables:
            for row in range(table.rowCount()):
                if not needle:
                    table.setRowHidden(row, False)
                    continue
                row_text = " ".join(
                    table.item(row, col).text().lower() if table.item(row, col) else ""
                    for col in range(table.columnCount())
                )
                table.setRowHidden(row, needle not in row_text)


class BlacklistDialog(QDialog):
    """Firewall IP blacklist manager powered by controller block/unblock/clear APIs."""

    def __init__(self, controller: Any, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.controller = controller
        self.setWindowTitle("VoidBox Firewall IP Blacklist")
        self.resize(780, 480)
        self.setMinimumSize(600, 380)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        add_group = QGroupBox("Block IP Address")
        add_layout = QHBoxLayout(add_group)
        add_layout.setContentsMargins(10, 10, 10, 10)
        add_layout.setSpacing(8)

        self.ip_edit = QLineEdit()
        self.ip_edit.setObjectName("MonospaceInput")
        self.ip_edit.setPlaceholderText("IPv4 or IPv6 address (e.g., 203.0.113.42)")
        self.ip_edit.setToolTip("Enter an IPv4 or IPv6 address to block in Windows Firewall")

        self.reason_edit = QLineEdit()
        self.reason_edit.setPlaceholderText("Reason (optional, e.g., Manual C2 block)")
        self.reason_edit.setToolTip("Optional note recorded alongside the firewall block entry")

        self.block_btn = QPushButton("Block IP")
        self.block_btn.setObjectName("DangerButton")
        self.block_btn.setProperty("role", "danger")
        self.block_btn.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.block_btn.setToolTip("Add a Windows Firewall outbound/inbound block rule for this IP")
        self.block_btn.clicked.connect(self._on_block_clicked)

        add_layout.addWidget(self.ip_edit, 2)
        add_layout.addWidget(self.reason_edit, 2)
        add_layout.addWidget(self.block_btn)
        layout.addWidget(add_group)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["IP Address", "Reason", "Added / Status", "Rule Name"])
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.setToolTip("Active VoidBox firewall IP block entries")
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        layout.addWidget(self.table, 1)

        self.status_label = QLabel("Ready.")
        self.status_label.setObjectName("MutedLabel")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self.unblock_btn = QPushButton("Unblock Selected")
        self.unblock_btn.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.unblock_btn.setToolTip("Remove the firewall block rule for the selected IP row")
        self.unblock_btn.clicked.connect(self._on_unblock_clicked)

        self.clear_all_btn = QPushButton("Clear All VoidBox Rules")
        self.clear_all_btn.setObjectName("WarningButton")
        self.clear_all_btn.setProperty("role", "warning")
        self.clear_all_btn.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.clear_all_btn.setToolTip("Delete all firewall rules created by VoidBox")
        self.clear_all_btn.clicked.connect(self._on_clear_all_clicked)

        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.refresh_btn.setToolTip("Reload the current blacklist from the controller")
        self.refresh_btn.clicked.connect(self.refresh_list)

        self.close_btn = QPushButton("Close")
        self.close_btn.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.close_btn.setToolTip("Close the firewall IP blacklist manager")
        self.close_btn.clicked.connect(self.accept)

        btn_row.addWidget(self.unblock_btn)
        btn_row.addWidget(self.clear_all_btn)
        btn_row.addWidget(self.refresh_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(self.close_btn)
        layout.addLayout(btn_row)

        self.refresh_list()

    def _set_status(self, ok: bool, msg: str) -> None:
        color = "#86efac" if ok else "#fca5a5"
        prefix = "[OK]" if ok else "[ERROR]"
        self.status_label.setText(f"{prefix} {msg}")
        self.status_label.setStyleSheet(f"color: {color}; font-weight: 600;")

    def refresh_list(self) -> None:
        try:
            entries = self.controller.get_blacklist() or []
        except Exception as exc:
            self._set_status(False, f"Failed to load blacklist: {exc}")
            return

        self.table.setRowCount(0)
        for row_data in entries:
            row = self.table.rowCount()
            self.table.insertRow(row)
            ip_val = str(row_data.get("ip") or row_data.get("address") or "")
            reason_val = str(row_data.get("reason") or "")
            time_val = str(
                row_data.get("added_iso")
                or row_data.get("timestamp")
                or row_data.get("added_at")
                or row_data.get("created_iso")
                or row_data.get("status")
                or ""
            )
            rule_val = str(row_data.get("rule_name") or row_data.get("rule") or row_data.get("scope") or "")

            ip_item = QTableWidgetItem(ip_val)
            ip_item.setForeground(QColor("#fca5a5"))
            self.table.setItem(row, 0, ip_item)
            self.table.setItem(row, 1, QTableWidgetItem(reason_val))
            self.table.setItem(row, 2, QTableWidgetItem(time_val))
            self.table.setItem(row, 3, QTableWidgetItem(rule_val))

    def _on_block_clicked(self) -> None:
        ip = self.ip_edit.text().strip()
        if not ip:
            self._set_status(False, "Enter an IP address to block.")
            return
        reason = self.reason_edit.text().strip() or "Manual GUI blacklist"
        try:
            ok, msg = self.controller.block_ip(ip, reason=reason)
        except Exception as exc:
            self._set_status(False, f"Failed to block IP: {exc}")
            return
        self._set_status(bool(ok), msg or ("Blocked IP." if ok else "Failed to block IP."))
        if ok:
            self.ip_edit.clear()
        self.refresh_list()

    def _on_unblock_clicked(self) -> None:
        row = self.table.currentRow()
        if row < 0:
            self._set_status(False, "Select an IP row to unblock.")
            return
        ip_item = self.table.item(row, 0)
        ip = ip_item.text().strip() if ip_item else ""
        if not ip:
            self._set_status(False, "Selected row has no IP address.")
            return
        try:
            ok, msg = self.controller.unblock_ip(ip)
        except Exception as exc:
            self._set_status(False, f"Failed to unblock IP: {exc}")
            return
        self._set_status(bool(ok), msg or ("Unblocked IP." if ok else "Failed to unblock IP."))
        self.refresh_list()

    def _on_clear_all_clicked(self) -> None:
        try:
            ok, msg = self.controller.clear_all_firewall_rules()
        except Exception as exc:
            self._set_status(False, f"Failed to clear VoidBox rules: {exc}")
            return
        self._set_status(bool(ok), msg or ("Cleared all VoidBox firewall rules." if ok else "Clear failed."))
        self.refresh_list()


def _fallback_generate_wsb_xml(
    host_share_dir: str,
    standalone_exe: bool,
    networking: bool,
    vgpu: bool,
    clipboard: bool,
    auto_launch: bool,
) -> str:
    """Fallback Windows Sandbox .wsb XML generator when voidbox.core.wsb_generator is unavailable."""
    share_clean = host_share_dir.strip() or r"C:\SandboxShare"
    sandbox_share = r"C:\Users\WDAGUtilityAccount\Desktop\SandboxShare"
    logon_block = ""
    if auto_launch:
        if standalone_exe:
            cmd = f"{sandbox_share}\\VoidBox.exe"
        else:
            cmd = f'cmd.exe /c start "" "{sandbox_share}\\Launch_VoidBox.bat"'
        logon_block = (
            "  <LogonCommand>\n"
            f"    <Command>{xml_escape(cmd)}</Command>\n"
            "  </LogonCommand>\n"
        )
    return (
        "<Configuration>\n"
        f"  <VGpu>{'Enable' if vgpu else 'Disable'}</VGpu>\n"
        f"  <Networking>{'Enable' if networking else 'Disable'}</Networking>\n"
        f"  <ClipboardRedirection>{'Enable' if clipboard else 'Disable'}</ClipboardRedirection>\n"
        "  <MappedFolders>\n"
        "    <MappedFolder>\n"
        f"      <HostFolder>{xml_escape(share_clean.rstrip(chr(92) + '/') + chr(92) + 'Samples')}</HostFolder>\n"
        f"      <SandboxFolder>{xml_escape(sandbox_share + chr(92) + 'Samples')}</SandboxFolder>\n"
        "      <ReadOnly>true</ReadOnly>\n"
        "    </MappedFolder>\n"
        "    <MappedFolder>\n"
        f"      <HostFolder>{xml_escape(share_clean.rstrip(chr(92) + '/') + chr(92) + 'Reports')}</HostFolder>\n"
        f"      <SandboxFolder>{xml_escape(sandbox_share + chr(92) + 'Reports')}</SandboxFolder>\n"
        "      <ReadOnly>false</ReadOnly>\n"
        "    </MappedFolder>\n"
        "  </MappedFolders>\n"
        f"{logon_block}"
        "</Configuration>\n"
    )


class WsbSetupWidget(QWidget):
    """Host Windows Sandbox share folder & Sandbox_Runner.wsb generator UI."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        scroll.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        title = QLabel("Windows Sandbox (.wsb) Setup & Share Generator")
        title.setObjectName("SectionTitle")
        title.setWordWrap(True)
        layout.addWidget(title)

        share_row = QHBoxLayout()
        share_row.setSpacing(8)
        share_label = QLabel("Host Share Folder:")
        self.share_dir_edit = QLineEdit(r"C:\SandboxShare")
        self.share_dir_edit.setObjectName("MonospaceInput")
        self.share_dir_edit.setToolTip("Host folder mapped into Windows Sandbox for VoidBox and reports")
        self.browse_share_btn = QPushButton("Browse...")
        self.browse_share_btn.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.browse_share_btn.setToolTip("Choose the host folder to share with Windows Sandbox")
        self.browse_share_btn.clicked.connect(self._on_browse_share)
        share_row.addWidget(share_label)
        share_row.addWidget(self.share_dir_edit, 1)
        share_row.addWidget(self.browse_share_btn)
        layout.addLayout(share_row)

        built_exe = find_built_exe_path()
        opts_group = QGroupBox("Sandbox Policy Options")
        opts_group.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Minimum)
        opts_layout = QVBoxLayout(opts_group)
        opts_layout.setContentsMargins(10, 10, 10, 10)
        opts_layout.setSpacing(6)

        row1 = QHBoxLayout()
        row1.setSpacing(12)
        self.chk_standalone = QCheckBox("Standalone VoidBox.exe Mode")
        self.chk_standalone.setChecked(built_exe is not None)
        self.chk_standalone.setToolTip("Copy dist/VoidBox.exe into the share folder and launch it directly in the sandbox")
        self.chk_networking = QCheckBox("Networking")
        self.chk_networking.setChecked(False)
        self.chk_networking.setToolTip("Allow network access inside Windows Sandbox (keep off for safer isolation)")
        self.chk_vgpu = QCheckBox("vGPU")
        self.chk_vgpu.setChecked(True)
        self.chk_vgpu.setToolTip("Enable virtualized GPU rendering inside Windows Sandbox")
        row1.addWidget(self.chk_standalone)
        row1.addWidget(self.chk_networking)
        row1.addWidget(self.chk_vgpu)
        row1.addStretch(1)

        row2 = QHBoxLayout()
        row2.setSpacing(12)
        self.chk_clipboard = QCheckBox("Clipboard")
        self.chk_clipboard.setChecked(False)
        self.chk_clipboard.setToolTip("Share clipboard between host and Windows Sandbox")
        self.chk_auto_launch = QCheckBox("Auto-Launch on Boot")
        self.chk_auto_launch.setChecked(True)
        self.chk_auto_launch.setToolTip("Automatically start VoidBox when Windows Sandbox boots")
        row2.addWidget(self.chk_clipboard)
        row2.addWidget(self.chk_auto_launch)
        row2.addStretch(1)

        exe_hint = QLabel(
            f"Detected VoidBox.exe: {built_exe}"
            if built_exe is not None
            else "No dist/VoidBox.exe detected yet (source runner batch fallback will be used unless standalone exe exists)."
        )
        exe_hint.setObjectName("MutedLabel")
        exe_hint.setWordWrap(True)

        opts_layout.addLayout(row1)
        opts_layout.addLayout(row2)
        opts_layout.addWidget(exe_hint)
        layout.addWidget(opts_group)

        preview_label = QLabel("Live Sandbox_Runner.wsb XML Preview:")
        preview_label.setObjectName("MutedLabel")
        layout.addWidget(preview_label)

        self.xml_preview = QPlainTextEdit()
        self.xml_preview.setObjectName("MonospaceView")
        self.xml_preview.setReadOnly(True)
        self.xml_preview.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.xml_preview.setMinimumHeight(_text_box_height(self.xml_preview, 4))
        self.xml_preview.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.xml_preview.setToolTip("Live preview of the generated Sandbox_Runner.wsb configuration XML")
        layout.addWidget(self.xml_preview, 1)

        action_row = QHBoxLayout()
        action_row.setSpacing(8)
        self.generate_btn = QPushButton("Create Share Folder && Generate Sandbox_Runner.wsb")
        self.generate_btn.setObjectName("PrimaryButton")
        self.generate_btn.setProperty("role", "primary")
        self.generate_btn.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.generate_btn.setToolTip("Create the host share directory and write Sandbox_Runner.wsb")
        self.generate_btn.clicked.connect(self.generate_wsb_bundle)
        action_row.addWidget(self.generate_btn)
        action_row.addStretch(1)
        layout.addLayout(action_row)

        self.status_label = QLabel("Ready to generate Sandbox_Runner.wsb.")
        self.status_label.setObjectName("MutedLabel")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        scroll.setWidget(content)
        outer.addWidget(scroll)

        self.share_dir_edit.textChanged.connect(self.refresh_preview)
        self.chk_standalone.toggled.connect(self.refresh_preview)
        self.chk_networking.toggled.connect(self.refresh_preview)
        self.chk_vgpu.toggled.connect(self.refresh_preview)
        self.chk_clipboard.toggled.connect(self.refresh_preview)
        self.chk_auto_launch.toggled.connect(self.refresh_preview)

        self.refresh_preview()

    def _on_browse_share(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self,
            "Select Host Sandbox Share Folder",
            self.share_dir_edit.text().strip() or r"C:\SandboxShare",
        )
        if chosen:
            self.share_dir_edit.setText(os.path.normpath(chosen))

    def _load_wsb_module(self) -> Any:
        try:
            return importlib.import_module("voidbox.core.wsb_generator")
        except Exception:
            return None

    def _build_wsb_config(self, mod: Any) -> Any:
        cfg_cls = getattr(mod, "WsbConfig", None) if mod is not None else None
        if cfg_cls is None:
            return None

        share_dir = self.share_dir_edit.text().strip() or r"C:\SandboxShare"
        logical_map = {
            ("host_share_dir", "share_dir", "host_folder", "sandbox_share_dir", "host_dir"): share_dir,
            ("standalone_exe_mode", "standalone_exe", "standalone_mode", "standalone_voidbox", "use_exe", "prefer_exe", "copy_exe", "standalone"): self.chk_standalone.isChecked(),
            ("networking", "enable_networking", "network"): self.chk_networking.isChecked(),
            ("vgpu", "enable_vgpu", "v_gpu"): self.chk_vgpu.isChecked(),
            ("clipboard", "enable_clipboard", "clipboard_redirection"): self.chk_clipboard.isChecked(),
            ("auto_launch", "auto_launch_on_boot", "auto_start", "enable_logon_command", "logon_launch"): self.chk_auto_launch.isChecked(),
        }

        param_names: set[str] = set()
        if is_dataclass(cfg_cls):
            param_names = {f.name for f in fields(cfg_cls)}
        else:
            try:
                param_names = set(inspect.signature(cfg_cls).parameters.keys())
            except Exception:
                param_names = set()

        kwargs: dict[str, Any] = {}
        for aliases, value in logical_map.items():
            for name in aliases:
                if name in param_names:
                    kwargs[name] = value
                    break
        try:
            return cfg_cls(**kwargs)
        except Exception:
            return None

    def _render_xml(self) -> str:
        mod = self._load_wsb_module()
        cfg = self._build_wsb_config(mod)
        if mod is not None and cfg is not None:
            for fn_name in ("generate_wsb_xml", "render_wsb_xml", "build_wsb_xml", "to_wsb_xml", "create_wsb_xml"):
                fn = getattr(mod, fn_name, None)
                if callable(fn):
                    try:
                        res = fn(cfg)
                        if isinstance(res, str) and "<Configuration" in res:
                            return res
                    except Exception:
                        pass
            if hasattr(cfg, "to_xml") and callable(cfg.to_xml):
                try:
                    res = cfg.to_xml()
                    if isinstance(res, str) and "<Configuration" in res:
                        return res
                except Exception:
                    pass

        return _fallback_generate_wsb_xml(
            host_share_dir=self.share_dir_edit.text().strip() or r"C:\SandboxShare",
            standalone_exe=self.chk_standalone.isChecked(),
            networking=self.chk_networking.isChecked(),
            vgpu=self.chk_vgpu.isChecked(),
            clipboard=self.chk_clipboard.isChecked(),
            auto_launch=self.chk_auto_launch.isChecked(),
        )

    def refresh_preview(self) -> None:
        self.xml_preview.setPlainText(self._render_xml())

    def generate_wsb_bundle(self) -> Optional[Path]:
        share_dir_str = self.share_dir_edit.text().strip() or r"C:\SandboxShare"
        mod = self._load_wsb_module()
        cfg = self._build_wsb_config(mod)
        target_wsb = Path(share_dir_str) / "Sandbox_Runner.wsb"

        if mod is not None and cfg is not None:
            write_fn = getattr(mod, "write_wsb_file", None)
            if callable(write_fn):
                try:
                    written = write_fn(str(target_wsb), cfg, create_share_dir=True)
                    wsb_path = Path(str(written))
                    self.status_label.setText(f"[OK] Created share folder and wrote {wsb_path}")
                    self.status_label.setStyleSheet("color: #86efac; font-weight: 600;")
                    self.refresh_preview()
                    return wsb_path
                except Exception as exc:
                    self.status_label.setText(f"[ERROR] wsb_generator failed: {exc}")
                    self.status_label.setStyleSheet("color: #fca5a5; font-weight: 600;")
                    return None

            for fn_name in (
                "create_share_and_wsb",
                "setup_sandbox_share",
                "generate_wsb_bundle",
                "write_wsb_and_share",
                "create_sandbox_bundle",
                "generate_sandbox_runner",
                "export_wsb",
            ):
                fn = getattr(mod, fn_name, None)
                if callable(fn):
                    try:
                        res = fn(cfg)
                        wsb_path = Path(str(res)) if isinstance(res, (str, Path)) else target_wsb
                        self.status_label.setText(f"[OK] Generated Windows Sandbox bundle in {share_dir_str} ({wsb_path})")
                        self.status_label.setStyleSheet("color: #86efac; font-weight: 600;")
                        self.refresh_preview()
                        return wsb_path
                    except Exception as exc:
                        self.status_label.setText(f"[ERROR] wsb_generator failed: {exc}")
                        self.status_label.setStyleSheet("color: #fca5a5; font-weight: 600;")
                        return None

        try:
            share_path = Path(share_dir_str)
            share_path.mkdir(parents=True, exist_ok=True)
            (share_path / "Reports").mkdir(parents=True, exist_ok=True)

            if self.chk_standalone.isChecked():
                built_exe = find_built_exe_path()
                if built_exe is not None and built_exe.is_file():
                    dest_exe = share_path / "VoidBox.exe"
                    if built_exe.resolve() != dest_exe.resolve():
                        shutil.copy2(built_exe, dest_exe)

            wsb_path = share_path / "Sandbox_Runner.wsb"
            xml_text = self._render_xml()
            wsb_path.write_text(xml_text, encoding="utf-8")
            self.status_label.setText(f"[OK] Created share folder and wrote {wsb_path}")
            self.status_label.setStyleSheet("color: #86efac; font-weight: 600;")
            return wsb_path
        except Exception as exc:
            self.status_label.setText(f"[ERROR] Failed to create Sandbox bundle: {exc}")
            self.status_label.setStyleSheet("color: #fca5a5; font-weight: 600;")
            return None
