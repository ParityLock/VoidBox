"""Main PyQt5 behavioral sandbox window for VoidBox."""

from __future__ import annotations

import html
import os
from pathlib import Path
import re
import threading
from typing import Any, Optional

from PyQt5.QtCore import QEvent, Qt, QTimer, QUrl, pyqtSignal
from PyQt5.QtGui import QCloseEvent, QColor, QDesktopServices, QFont, QFontMetrics, QIcon, QKeySequence
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QActionGroup,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QStatusBar,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from voidbox.core.models import (
    DnsQueryInfo,
    EventCategory,
    HeuristicHit,
    KillSwitchRecord,
    MemoryDumpResult,
    NetworkConnInfo,
    ProcessInfo,
    Severity,
    SystemDiff,
    TamperAction,
    TargetConfig,
    TargetMetadata,
    TargetMode,
    TelemetryEvent,
    VerdictStatus,
    VerdictTransition,
)
from voidbox.core.paths import get_app_dir, get_meipass_dir, get_writable_data_dir
from voidbox.gui.graph_view import BehaviorMapWidget
from voidbox.gui.snow_overlay import SnowOverlayWidget, SpeechBubbleHint, is_winter_season
from voidbox.gui.theme import (
    SEVERITY_COLORS,
    THEME_LABELS,
    VERDICT_COLORS,
    apply_theme,
    apply_windows_titlebar_theme,
    get_active_qss,
    get_active_theme,
    save_theme_preference,
)
from voidbox.gui.widgets import (
    BlacklistDialog,
    RulesReferenceDialog,
    VerdictBanner,
    WinRDeobfuscatorPanel,
    WsbSetupWidget,
    format_elapsed_ms,
)

_HASH_KEY_PATTERNS = ("hash", "md5", "sha1", "sha256", "sha512", "imphash", "ssdeep", "tlsh", "authentihash")
_LONG_HEX_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_MAX_GUI_EVENTS = 10000


def _coerce_severity(sev: Any) -> Severity:
    if isinstance(sev, Severity):
        return sev
    try:
        return Severity(str(sev).upper())
    except Exception:
        return Severity.INFO


def _coerce_category(cat: Any) -> EventCategory:
    if isinstance(cat, EventCategory):
        return cat
    try:
        return EventCategory(str(cat).upper())
    except Exception:
        return EventCategory.SYSTEM


def _coerce_verdict(verdict: Any) -> VerdictStatus:
    if isinstance(verdict, VerdictStatus):
        return verdict
    try:
        return VerdictStatus(str(verdict).upper())
    except Exception:
        return VerdictStatus.IDLE


def _is_hash_like(key: str, value: Any) -> bool:
    key_l = key.lower()
    if any(pat in key_l for pat in _HASH_KEY_PATTERNS):
        return True
    if isinstance(value, str) and _LONG_HEX_RE.match(value.strip()):
        return True
    return False


def _format_metadata_text(metadata: Optional[TargetMetadata]) -> str:
    """Format TargetMetadata for the Process Tree tab while omitting long cryptographic hashes."""
    if metadata is None:
        return "No target metadata captured yet.\nStart an analysis session to inspect target properties."

    mode_str = metadata.mode.value if isinstance(metadata.mode, TargetMode) else str(metadata.mode)
    lines = [
        f"Display Name : {metadata.display_name or '(none)'}",
        f"Mode         : {mode_str}",
        f"Path         : {metadata.path or '(none)'}",
        f"Extension    : {metadata.extension or '(none)'}",
        f"Size         : {metadata.file_size_bytes:,} bytes",
        f"Created      : {metadata.created_iso or '(unknown)'}",
        f"Modified     : {metadata.modified_iso or '(unknown)'}",
        f"Command Line : {metadata.command_line or '(none)'}",
    ]

    if metadata.pe_info:
        pe_lines: list[str] = []
        for k, v in metadata.pe_info.items():
            if _is_hash_like(str(k), v):
                continue
            if isinstance(v, dict):
                filtered_sub = {
                    sk: sv for sk, sv in v.items() if not _is_hash_like(str(sk), sv)
                }
                if filtered_sub:
                    pe_lines.append(f"  {k}: {filtered_sub}")
            elif isinstance(v, list):
                filtered_list = [x for x in v if not (isinstance(x, str) and _LONG_HEX_RE.match(x.strip()))]
                if len(filtered_list) > 12:
                    pe_lines.append(f"  {k}: [{len(filtered_list)} entries]")
                else:
                    pe_lines.append(f"  {k}: {filtered_list}")
            else:
                pe_lines.append(f"  {k}: {v}")
        if pe_lines:
            lines.append("PE Info (hashes omitted):")
            lines.extend(pe_lines)

    if metadata.winr_deobfuscated:
        lines.append("Win+R Static Deobfuscation:")
        for k, v in metadata.winr_deobfuscated.items():
            if _is_hash_like(str(k), v):
                continue
            lines.append(f"  {k}: {v}")

    if metadata.notes:
        lines.append("Notes:")
        for note in metadata.notes:
            lines.append(f"  - {note}")

    return "\n".join(lines)


def _markdown_to_themed_html(md_text: str, theme_id: str = "dark") -> str:
    """Safely convert Markdown release notes into themed rich HTML for QTextBrowser."""
    tid = (theme_id or "dark").strip().lower()
    if tid == "light":
        fg = "#111827"
        muted = "#4b5563"
        h_fg = "#1d4ed8"
        code_bg = "#e5e7eb"
        code_fg = "#1f2937"
        border_col = "#cbd5e1"
    elif tid in ("full_dark", "oled"):
        fg = "#f3f4f6"
        muted = "#9ca3af"
        h_fg = "#60a5fa"
        code_bg = "#161b22"
        code_fg = "#93c5fd"
        border_col = "#1e293b"
    else:
        fg = "#e6e9ef"
        muted = "#9ca3af"
        h_fg = "#7dd3fc"
        code_bg = "#1e2636"
        code_fg = "#93c5fd"
        border_col = "#2b364a"

    def _format_inline(raw: str) -> str:
        esc = html.escape(raw)
        code_spans: list[str] = []

        def _store_code(m: re.Match[str]) -> str:
            idx = len(code_spans)
            code_spans.append(
                f'<code style="background:{code_bg}; color:{code_fg}; '
                f'font-family:Consolas,monospace; padding:1px 4px; border-radius:3px;">{m.group(1)}</code>'
            )
            return f"\x00CODE{idx}\x00"

        txt = re.sub(r"`([^`]+)`", _store_code, esc)
        txt = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", txt)
        for idx, span in enumerate(code_spans):
            txt = txt.replace(f"\x00CODE{idx}\x00", span)
        return txt

    out: list[str] = [
        f'<html><body style="color:{fg}; font-family:\'Segoe UI\',sans-serif; font-size:9.5pt; line-height:1.45;">'
    ]
    in_list = False
    for raw_line in (md_text or "").splitlines():
        stripped = raw_line.strip()
        if not stripped:
            if in_list:
                out.append("</ul>")
                in_list = False
            continue
        if stripped.startswith("### "):
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(
                f'<h4 style="color:{muted}; margin:8px 0 4px 0; font-size:9.5pt;">'
                f"{_format_inline(stripped[4:].strip())}</h4>"
            )
            continue
        if stripped.startswith("## "):
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(
                f'<h3 style="color:{h_fg}; border-bottom:1px solid {border_col}; '
                f'padding-bottom:3px; margin:10px 0 6px 0; font-size:10.5pt;">'
                f"{_format_inline(stripped[3:].strip())}</h3>"
            )
            continue
        if stripped.startswith("# "):
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(
                f'<h3 style="color:{h_fg}; margin:10px 0 6px 0; font-size:11pt;">'
                f"{_format_inline(stripped[2:].strip())}</h3>"
            )
            continue
        if stripped.startswith("- ") or stripped.startswith("* "):
            if not in_list:
                out.append('<ul style="margin:4px 0 6px 16px; padding-left:4px;">')
                in_list = True
            out.append(f'<li style="margin:3px 0;">{_format_inline(stripped[2:].strip())}</li>')
            continue

        if in_list:
            out.append("</ul>")
            in_list = False
        out.append(f'<p style="margin:4px 0;">{_format_inline(stripped)}</p>')

    if in_list:
        out.append("</ul>")
    out.append("</body></html>")
    return "\n".join(out)


class VoidBoxMainWindow(QMainWindow):
    """Primary dark cybersecurity GUI for controlling VoidBox and viewing live telemetry."""

    _update_check_done = pyqtSignal(dict, bool)
    _update_dl_progress = pyqtSignal(int, int, str)
    _update_dl_done = pyqtSignal(dict)
    _stop_done = pyqtSignal(object, str)
    _dump_done = pyqtSignal(list, str)

    def __init__(self, controller: Any, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.controller = controller

        self.setWindowTitle("VoidBox - Sandboxed Behavioral Analyzer")
        self.resize(1360, 860)
        self.setMinimumSize(1080, 700)
        self.setAcceptDrops(True)
        self.setStyleSheet(get_active_qss())
        for base_dir in (get_meipass_dir(), get_app_dir()):
            if base_dir is not None:
                ico = base_dir / "assets" / "voidbox.ico"
                if ico.is_file():
                    self.setWindowIcon(QIcon(str(ico)))
                    break

        self._all_events: list[TelemetryEvent] = []
        self._last_session_id: str = ""
        self._last_running_state: Optional[tuple[bool, bool, bool]] = None
        self._last_transitions_count: int = -1
        self._last_hits_sig: Any = None
        self._last_procs_sig: Any = None
        self._last_metadata_sig: Any = None
        self._last_conns_sig: Any = None
        self._last_dns_sig: Any = None
        self._last_dumps_sig: Any = None
        self._last_diff_sig: Any = None
        self._last_yara_sig: Any = None
        self._last_sni_fake_sig: Any = None
        self._last_quarantine_sig: Any = None
        self._current_pcap_path: str = ""
        self._current_quarantine_dir: str = ""
        self._replay_mode: bool = False
        self._replayed_summary: Any = None
        self._replayed_report_dir: str = ""
        self._manual_dumps_cache: list[MemoryDumpResult] = []
        self._latest_processes: list[ProcessInfo] = []
        self._was_running_poll: bool = False
        self._map_poll_ticks: int = 0
        self._vt_windows: list[Any] = []
        self._closed: bool = False
        self._stop_in_progress: bool = False
        self._dump_in_progress: bool = False
        self._update_downloading: bool = False
        self._update_cancel_requested: bool = False
        self._staged_update: Optional[dict[str, Any]] = None
        self._update_target_version: str = ""
        self._update_release_url: str = ""
        self._current_target_sha256: str = ""
        self._net_cache: tuple[list[NetworkConnInfo], list[DnsQueryInfo], list[dict[str, Any]], list[dict[str, Any]]] = ([], [], [], [])

        self._build_ui()
        self._install_delayed_splitter_hover()
        self._blackhole_hint_bubble = SpeechBubbleHint(self)
        self.snow_overlay = SnowOverlayWidget(
            self,
            self._get_snow_ledges,
            on_blackhole_used=self._on_blackhole_used,
        )
        self.snow_overlay.set_light_theme(get_active_theme() == "light")
        self.snow_overlay.set_frostbite_widget(self.btn_start)
        self.snow_overlay.set_accumulate_enabled(self.act_snow_accumulate.isChecked())
        self.snow_overlay.set_faster_snow(self.act_faster_snow.isChecked())
        self.snow_overlay.set_mouse_wind_enabled(self.act_mouse_wind.isChecked())
        self.snow_overlay.set_blackhole_enabled(self.act_blackhole_snow.isChecked())
        self.snow_overlay.set_blackhole_ascend(self.act_ascend_blackhole.isChecked())
        self.snow_overlay.set_snow_enabled(self.act_winter_snowfall.isChecked())
        self._connect_signals()
        self._update_control_buttons(running=False, frozen=False)

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(100)
        self._poll_timer.timeout.connect(self._on_poll_tick)
        self._poll_timer.start()

        self._update_check_done.connect(self._on_update_check_done)
        self._update_dl_progress.connect(self._on_bg_update_progress)
        self._update_dl_done.connect(self._on_bg_update_finished)
        self._stop_done.connect(self._on_stop_finished)
        self._dump_done.connect(self._on_dump_finished)
        if os.environ.get("QT_QPA_PLATFORM") != "offscreen" and self._load_ui_bool("check_updates_on_startup", True):
            QTimer.singleShot(1500, lambda: self._start_update_check(manual=False))

        self._on_poll_tick()

    # --- Layout helpers ---

    _ROLE_OBJECT_NAMES = {
        "primary": "PrimaryButton",
        "success": "SuccessButton",
        "warning": "WarningButton",
        "danger": "DangerButton",
    }

    @classmethod
    def _make_button(cls, text: str, tooltip: str, role: Optional[str] = None) -> QPushButton:
        """Create a push button that sizes itself from its text (no fixed widths)."""
        btn = QPushButton(text)
        btn.setToolTip(tooltip)
        btn.setStatusTip(tooltip)
        if role:
            btn.setProperty("role", role)
            obj_name = cls._ROLE_OBJECT_NAMES.get(role)
            if obj_name:
                btn.setObjectName(obj_name)
        btn.setSizePolicy(QSizePolicy.Minimum, QSizePolicy.Minimum)
        app = QApplication.instance()
        fm = QFontMetrics(app.font()) if app is not None else btn.fontMetrics()
        btn.setMinimumHeight(max(34, fm.height() + 16))
        btn.setCursor(Qt.PointingHandCursor)
        return btn

    @staticmethod
    def _configure_tab_widget(tabs: QTabWidget) -> None:
        """Never elide or squeeze tab titles; scroll instead when space runs out."""
        tabs.setElideMode(Qt.ElideNone)
        tabs.setUsesScrollButtons(True)
        bar = tabs.tabBar()
        bar.setElideMode(Qt.ElideNone)
        bar.setExpanding(False)
        bar.setUsesScrollButtons(True)

    @staticmethod
    def _configure_combo(combo: QComboBox, tooltip: str, min_chars: int = 0) -> None:
        """Let combos size to their longest item so text never runs under the arrow."""
        combo.setToolTip(tooltip)
        if min_chars > 0:
            combo.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
            combo.setMinimumContentsLength(min_chars)
        else:
            combo.setSizeAdjustPolicy(QComboBox.AdjustToContents)
        combo.setSizePolicy(QSizePolicy.Minimum, QSizePolicy.Fixed)

    @staticmethod
    def _group_layout(group: QGroupBox, horizontal: bool = False, compact: bool = False) -> Any:
        layout = QHBoxLayout(group) if horizontal else QVBoxLayout(group)
        if compact:
            layout.setContentsMargins(6, 4, 6, 4)
            layout.setSpacing(4)
        else:
            layout.setContentsMargins(8, 6, 8, 6)
            layout.setSpacing(6)
        return layout

    @staticmethod
    def _wrap_with_empty_state(widget: QWidget, empty_text: str) -> tuple[QStackedWidget, QLabel]:
        stack = QStackedWidget()
        empty_lbl = QLabel(empty_text)
        empty_lbl.setObjectName("MutedLabel")
        empty_lbl.setAlignment(Qt.AlignCenter)
        empty_lbl.setWordWrap(True)
        empty_lbl.setContentsMargins(16, 12, 16, 12)
        empty_lbl.setFont(QFont("Segoe UI", 9))
        stack.addWidget(empty_lbl)
        stack.addWidget(widget)
        stack.setCurrentIndex(0)
        return stack, empty_lbl

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(8, 6, 8, 6)
        main_layout.setSpacing(6)

        # --- Compact Control deck: Target & Launch | (Active Protection + Quick Actions) ---
        controls = QWidget()
        controls.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Minimum)
        controls_layout = QHBoxLayout(controls)
        controls_layout.setContentsMargins(0, 0, 0, 0)
        controls_layout.setSpacing(8)
        controls_layout.addWidget(self._build_target_launch_group(), 3)

        side_col = QVBoxLayout()
        side_col.setContentsMargins(0, 0, 0, 0)
        side_col.setSpacing(6)
        side_col.addWidget(self._build_protection_group())
        side_col.addWidget(self._build_quick_actions_group())
        controls_layout.addLayout(side_col, 1)

        # --- Results pane: verdict banner, kill-switch alert, telemetry tabs ---
        results = QWidget()
        results_layout = QVBoxLayout(results)
        results_layout.setContentsMargins(0, 0, 0, 0)
        results_layout.setSpacing(6)

        self.verdict_banner = VerdictBanner()
        results_layout.addWidget(self.verdict_banner)

        self.kill_switch_alert = QLabel("")
        self.kill_switch_alert.setObjectName("KillSwitchAlert")
        self.kill_switch_alert.setVisible(False)
        self.kill_switch_alert.setWordWrap(True)
        self.kill_switch_alert.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.kill_switch_alert.setToolTip("The self-protect kill-switch fired during this session.")
        results_layout.addWidget(self.kill_switch_alert)

        self.telemetry_tabs = QTabWidget()
        self._configure_tab_widget(self.telemetry_tabs)
        self.behavior_map = BehaviorMapWidget(
            on_refresh_requested=self._refresh_behavior_map,
            on_open_html_requested=self._on_open_html_graph_clicked,
        )
        telemetry_pages = (
            (self._build_timeline_verdict_tab(), "Timeline",
             "Live event timeline, verdict transitions and triggered heuristic rules"),
            (self.behavior_map, "Behavior Map",
             "Interactive Any.Run-style attack graph of processes, files, registry, network/SNI, and YARA hits"),
            (self._build_process_tree_tab(), "Processes",
             "Observed process hierarchy and target metadata"),
            (self._build_network_dns_tab(), "Network",
             "Wireshark-style live network stream: TCP/UDP connections, TLS SNI, HTTP Host, DNS, and FakeNet"),
            (self._build_detections_quarantine_tab(), "Detections",
             "[Pro] YARA signature matches, captured TLS SNI / FakeNet C2 decoys, and quarantined dropped files"),
            (self._build_files_registry_tab(), "Files && Reg",
             "[Pro] File system and registry activity"),
            (self._build_memory_evasion_tab(), "Memory",
             "[Pro] Memory dumps, extracted IOCs and anti-VM / ETW evasion feed"),
            (self._build_diff_sandbox_tab(), "Diff && Sandbox",
             "[Pro] Before/after system diff and Windows Sandbox (.wsb) generator"),
        )
        for page, title, tip in telemetry_pages:
            idx = self.telemetry_tabs.addTab(page, title)
            self.telemetry_tabs.setTabToolTip(idx, tip)
        self.telemetry_tabs.currentChanged.connect(self._on_telemetry_tab_changed)
        self.target_mode_tabs.currentChanged.connect(
            lambda _idx: self.snow_overlay.refresh_ledges_now() if hasattr(self, "snow_overlay") else None
        )
        results_layout.addWidget(self.telemetry_tabs, 1)

        self.main_splitter = QSplitter(Qt.Vertical)
        self.main_splitter.setChildrenCollapsible(False)
        self.main_splitter.setHandleWidth(5)
        self.main_splitter.addWidget(controls)
        self.main_splitter.addWidget(results)
        self.main_splitter.setStretchFactor(0, 0)
        self.main_splitter.setStretchFactor(1, 1)
        self.main_splitter.setSizes([215, 645])
        main_layout.addWidget(self.main_splitter, 1)

        self._build_menu_bar()

        # Status Bar (with non-blocking Chrome/VSCode-style background update pill)
        status_bar = QStatusBar()
        self.setStatusBar(status_bar)

        self._update_tray = QWidget()
        ut_lay = QHBoxLayout(self._update_tray)
        ut_lay.setContentsMargins(4, 0, 8, 0)
        ut_lay.setSpacing(6)
        self._update_tray_label = QLabel("")
        self._update_tray_label.setObjectName("MutedLabel")
        self._update_tray_bar = QProgressBar()
        self._update_tray_bar.setRange(0, 100)
        self._update_tray_bar.setValue(0)
        self._update_tray_bar.setFixedWidth(115)
        self._update_tray_bar.setFixedHeight(14)
        self._update_tray_bar.setTextVisible(False)
        self._btn_update_restart = QPushButton("Restart to Update")
        self._btn_update_restart.setObjectName("PrimaryButton")
        self._btn_update_restart.setFixedHeight(22)
        self._btn_update_restart.setCursor(Qt.PointingHandCursor)
        self._btn_update_restart.setToolTip("Apply the downloaded update and restart VoidBox into the new version")
        self._btn_update_restart.clicked.connect(self._on_restart_to_update_clicked)
        self._btn_update_restart.setVisible(False)
        self._btn_update_cancel = QPushButton("Cancel")
        self._btn_update_cancel.setFixedHeight(22)
        self._btn_update_cancel.setCursor(Qt.PointingHandCursor)
        self._btn_update_cancel.setToolTip("Cancel the ongoing update download or dismiss the update bar")
        self._btn_update_cancel.clicked.connect(self._on_cancel_or_dismiss_update)
        ut_lay.addWidget(self._update_tray_label)
        ut_lay.addWidget(self._update_tray_bar)
        ut_lay.addWidget(self._btn_update_restart)
        ut_lay.addWidget(self._btn_update_cancel)
        self._update_tray.setVisible(False)
        status_bar.addPermanentWidget(self._update_tray)

        self.session_status_label = QLabel("Session: (none)")
        self.session_status_label.setObjectName("MutedLabel")
        self.session_status_label.setToolTip("Identifier of the current analysis session")
        status_bar.addPermanentWidget(self.session_status_label)
        status_bar.showMessage("VoidBox ready.")

    def _build_target_launch_group(self) -> QGroupBox:
        group = QGroupBox("Target && Launch")
        layout = self._group_layout(group, compact=True)

        self.target_mode_tabs = QTabWidget()
        self._configure_tab_widget(self.target_mode_tabs)
        self.target_mode_tabs.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        idx = self.target_mode_tabs.addTab(self._build_file_target_tab(), "Executable / Script")
        self.target_mode_tabs.setTabToolTip(idx, "Analyze an executable or script file")
        self.winr_panel = WinRDeobfuscatorPanel()
        winr_scroll = QScrollArea()
        winr_scroll.setWidgetResizable(True)
        winr_scroll.setFrameShape(QFrame.NoFrame)
        winr_scroll.setWidget(self.winr_panel)
        idx = self.target_mode_tabs.addTab(winr_scroll, "Win+R Command")
        self.target_mode_tabs.setTabToolTip(
            idx, "Analyze a pasted Win+R / 'fake CAPTCHA' scam command (deobfuscated before launch)"
        )
        layout.addWidget(self.target_mode_tabs, 1)

        launch_row = QHBoxLayout()
        launch_row.setContentsMargins(0, 0, 0, 0)
        launch_row.setSpacing(5)

        timeout_label = QLabel("Timeout")
        self.timeout_combo = QComboBox()
        for label, secs in (("Unlimited", 0), ("30 s", 30), ("60 s", 60), ("120 s", 120), ("300 s", 300)):
            self.timeout_combo.addItem(label, secs)
        self.timeout_combo.setCurrentIndex(0)  # Unlimited default
        self._configure_combo(
            self.timeout_combo,
            "Automatically stop the session and export the report after this time (defaults to Unlimited)",
            min_chars=10,
        )
        timeout_label.setBuddy(self.timeout_combo)
        timeout_label.setToolTip(self.timeout_combo.toolTip())
        launch_row.addWidget(timeout_label)
        launch_row.addWidget(self.timeout_combo)

        self.extend_timeout_buttons: list[tuple[QPushButton, int]] = []
        for ext_label, ext_secs in (("+15s", 15), ("+30s", 30), ("+1m", 60), ("+5m", 300)):
            ext_btn = self._make_button(
                ext_label,
                f"Add {ext_label} to the active session timeout without restarting",
            )
            ext_btn.setProperty("compact", True)
            ext_btn.setEnabled(False)
            launch_row.addWidget(ext_btn)
            self.extend_timeout_buttons.append((ext_btn, ext_secs))

        launch_row.addStretch(1)

        self.btn_freeze = self._make_button(
            "Freeze", "Suspend all target processes (they can be resumed later)", "warning"
        )
        self.btn_freeze.setProperty("compact", True)
        self.btn_resume = self._make_button("Resume", "Resume the frozen target processes", "success")
        self.btn_resume.setProperty("compact", True)
        self.btn_stop_export = self._make_button(
            "Stop && Export",
            "Stop the session, terminate the target and export the full report",
            "warning",
        )
        self.btn_stop_export.setProperty("compact", True)
        self.btn_force_kill = self._make_button(
            "Force Kill", "Immediately terminate the whole target process tree", "danger"
        )
        self.btn_force_kill.setProperty("compact", True)
        self.btn_start = self._make_button(
            "Start Analysis",
            "Launch the target in the monitored sandbox and start collecting telemetry",
            "primary",
        )
        for btn in (self.btn_freeze, self.btn_resume, self.btn_stop_export, self.btn_force_kill, self.btn_start):
            launch_row.addWidget(btn)
        layout.addLayout(launch_row)
        return group

    def _build_protection_group(self) -> QGroupBox:
        group = QGroupBox("Active Protection")
        layout = QVBoxLayout(group)
        layout.setContentsMargins(8, 4, 8, 4)
        layout.setSpacing(3)

        self.chk_block_outbound = QCheckBox("Block all outbound traffic")
        self.chk_block_outbound.setToolTip(
            "Add firewall rules that block every outbound connection as soon as the target starts"
        )
        self.chk_strict_lockdown = QCheckBox("Strict network lockdown")
        self.chk_strict_lockdown.setToolTip(
            "Strict sandbox network lockdown: only explicitly allowed traffic may leave the sandbox"
        )
        self.chk_self_protect = QCheckBox("Self-protect kill-switch")
        self.chk_self_protect.setToolTip(
            "Watch for tampering with VoidBox itself (debuggers, process kills, injection) and react automatically"
        )
        self.chk_self_protect.setChecked(True)
        for chk in (self.chk_block_outbound, self.chk_strict_lockdown, self.chk_self_protect):
            layout.addWidget(chk)

        tamper_row = QHBoxLayout()
        tamper_row.setContentsMargins(0, 0, 0, 0)
        tamper_row.setSpacing(6)
        tamper_label = QLabel("Tamper:")
        tamper_label.setObjectName("MutedLabel")
        self.tamper_action_combo = QComboBox()
        self.tamper_action_combo.addItem("Freeze + Dump + Kill", TamperAction.FREEZE_DUMP_KILL)
        self.tamper_action_combo.addItem("Freeze Only", TamperAction.FREEZE_ONLY)
        self.tamper_action_combo.addItem("Force Kill", TamperAction.FORCE_KILL)
        self._configure_combo(
            self.tamper_action_combo, "What the kill-switch does to the target when tampering is detected"
        )
        tamper_label.setBuddy(self.tamper_action_combo)
        tamper_label.setToolTip(self.tamper_action_combo.toolTip())
        self.chk_self_protect.toggled.connect(self.tamper_action_combo.setEnabled)
        self.chk_self_protect.toggled.connect(tamper_label.setEnabled)
        tamper_row.addWidget(tamper_label)
        tamper_row.addWidget(self.tamper_action_combo, 1)
        layout.addLayout(tamper_row)
        return group

    def _build_quick_actions_group(self) -> QGroupBox:
        group = QGroupBox("Quick Actions")
        grid = QGridLayout(group)
        grid.setContentsMargins(8, 4, 8, 4)
        grid.setHorizontalSpacing(4)
        grid.setVerticalSpacing(4)

        self.btn_save_report = self._make_button(
            "Save Report", "Export the current session report to disk now (Ctrl+S)"
        )
        self.btn_save_report.setProperty("compact", True)
        self.btn_open_logs = self._make_button(
            "Open Logs", "Open the folder that contains session logs and exported reports"
        )
        self.btn_open_logs.setProperty("compact", True)
        self.btn_blacklist = self._make_button(
            "Blacklist", "View and edit the firewall IP blacklist"
        )
        self.btn_blacklist.setProperty("compact", True)
        self.btn_rules = self._make_button(
            "Rules", "Browse heuristic detection rules with examples and MITRE ATT&CK IDs"
        )
        self.btn_rules.setProperty("compact", True)
        self.btn_copy_ai_prompt = self._make_button(
            "Copy AI",
            "Copy a compact, clipboard-safe AI triage summary with MITRE ATT&CK IDs and defanged IOCs",
        )
        self.btn_copy_ai_prompt.setProperty("compact", True)
        self.btn_vt_scan = self._make_button(
            "VT Scan",
            "Check or auto-upload the selected target file using the built-in VirusTotal mini-widget",
        )
        self.btn_vt_scan.setProperty("compact", True)
        self.btn_vt_web = self._make_button(
            "VT Web",
            "Open the clean VirusTotal upload page in an independent mini browser window",
        )
        self.btn_vt_web.setProperty("compact", True)

        top_row = QHBoxLayout()
        top_row.setContentsMargins(0, 0, 0, 0)
        top_row.setSpacing(4)
        for btn in (self.btn_save_report, self.btn_open_logs, self.btn_blacklist, self.btn_rules):
            btn.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Minimum)
            top_row.addWidget(btn, 1)
        grid.addLayout(top_row, 0, 0)

        bottom_row = QHBoxLayout()
        bottom_row.setContentsMargins(0, 0, 0, 0)
        bottom_row.setSpacing(4)
        for btn in (self.btn_copy_ai_prompt, self.btn_vt_scan, self.btn_vt_web):
            btn.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Minimum)
            bottom_row.addWidget(btn, 1)
        grid.addLayout(bottom_row, 1, 0)

        show_vt = self._load_show_vt_buttons()
        self.btn_vt_scan.setVisible(show_vt)
        self.btn_vt_web.setVisible(show_vt)
        return group

    def _build_menu_bar(self) -> None:
        bar = self.menuBar()

        file_menu = bar.addMenu("&File")
        act_open_report = file_menu.addAction("Open Previous Report...")
        act_open_report.setShortcut(QKeySequence.Open)
        act_open_report.setStatusTip("Load a previously exported report.json session into VoidBox GUI for review")
        act_open_report.triggered.connect(self._on_open_previous_report_clicked)
        file_menu.addSeparator()
        act_save = file_menu.addAction("Save Report Now")
        act_save.setShortcut(QKeySequence.Save)
        act_save.setStatusTip(self.btn_save_report.toolTip())
        act_save.triggered.connect(self._on_save_report_clicked)
        act_logs = file_menu.addAction("Open Logs Folder")
        act_logs.setStatusTip(self.btn_open_logs.toolTip())
        act_logs.triggered.connect(self._on_open_logs_clicked)
        file_menu.addSeparator()
        act_exit = file_menu.addAction("Exit")
        act_exit.setShortcut(QKeySequence("Ctrl+Q"))
        act_exit.triggered.connect(self.close)

        tools_menu = bar.addMenu("&Tools")
        act_blacklist = tools_menu.addAction("Firewall Blacklist...")
        act_blacklist.setStatusTip(self.btn_blacklist.toolTip())
        act_blacklist.triggered.connect(self._on_blacklist_clicked)
        act_rules = tools_menu.addAction("Rules && Examples...")
        act_rules.setStatusTip(self.btn_rules.toolTip())
        act_rules.triggered.connect(self._on_rules_clicked)
        act_rules_editor = tools_menu.addAction("Rules && Allowlist Editor...")
        act_rules_editor.setStatusTip("Edit allowlist.json, community_rules.json, and custom YARA rules live")
        act_rules_editor.triggered.connect(self._on_rules_editor_clicked)
        tools_menu.addSeparator()
        act_dump = tools_menu.addAction("Dump Memory Now")
        act_dump.setStatusTip(self.btn_dump_memory.toolTip())
        act_dump.triggered.connect(self._on_dump_memory_clicked)

        settings_menu = bar.addMenu("&Settings")
        self._settings_menu_action = settings_menu.menuAction()
        themes_menu = settings_menu.addMenu("Themes")
        self._theme_action_group = QActionGroup(self)
        self._theme_action_group.setExclusive(True)
        self._theme_actions: dict[str, Any] = {}
        active_theme = get_active_theme()
        for theme_id, label in THEME_LABELS.items():
            act = themes_menu.addAction(label)
            act.setCheckable(True)
            act.setChecked(theme_id == active_theme)
            act.setStatusTip(f"Switch UI appearance to {label}")
            act.triggered.connect(lambda _checked=False, tid=theme_id: self._on_theme_selected(tid))
            self._theme_action_group.addAction(act)
            self._theme_actions[theme_id] = act
        themes_menu.addSeparator()
        self._winter_menu = themes_menu.addMenu("Winter")
        self.act_winter_snowfall = self._winter_menu.addAction("Winter Snowfall")
        self.act_winter_snowfall.setCheckable(True)
        snow_default = self._load_ui_bool("winter_snowfall_enabled", is_winter_season())
        self.act_winter_snowfall.setChecked(snow_default)
        self.act_winter_snowfall.setStatusTip(
            "Toggle interactive winter snowfall (auto-enabled Nov 15 - Mar 15 unless turned off)"
        )
        self.act_winter_snowfall.toggled.connect(self._on_toggle_winter_snowfall)
        self._winter_menu.addSeparator()

        self.act_faster_snow = self._winter_menu.addAction("Faster Snow")
        self.act_faster_snow.setCheckable(True)
        self.act_faster_snow.setChecked(self._load_ui_bool("winter_snowfall_faster", False))
        self.act_faster_snow.setEnabled(snow_default)
        self.act_faster_snow.setStatusTip("Increase snowfall speed and flake density (default is calm slow snow)")
        self.act_faster_snow.toggled.connect(self._on_toggle_faster_snow)

        self.act_mouse_wind = self._winter_menu.addAction("Mouse Wind")
        self.act_mouse_wind.setCheckable(True)
        self.act_mouse_wind.setChecked(self._load_ui_bool("winter_snowfall_mouse_wind", True))
        self.act_mouse_wind.setEnabled(snow_default)
        self.act_mouse_wind.setStatusTip("Subtle micro-breeze when your cursor brushes near snowflakes or snow mounds")
        self.act_mouse_wind.toggled.connect(self._on_toggle_mouse_wind)

        self.act_snow_accumulate = self._winter_menu.addAction("Accumulate on UI")
        self.act_snow_accumulate.setCheckable(True)
        acc_default = self._load_ui_bool("winter_snowfall_accumulate", False)
        self.act_snow_accumulate.setChecked(acc_default)
        self.act_snow_accumulate.setEnabled(snow_default)
        self.act_snow_accumulate.setStatusTip(
            "Let snow pile up into mounds with avalanches on UI panels (off by default for calm background snow)"
        )
        self.act_snow_accumulate.toggled.connect(self._on_toggle_snow_accumulate)

        self.act_snow_all_controls = self._winter_menu.addAction("Accumulate on All Controls")
        self.act_snow_all_controls.setCheckable(True)
        self.act_snow_all_controls.setChecked(self._load_ui_bool("winter_snowfall_all_controls", False))
        self.act_snow_all_controls.setEnabled(snow_default and acc_default)
        self.act_snow_all_controls.setStatusTip(
            "Allow snow mounds to accumulate on every visible button, input field, and combo box"
        )
        self.act_snow_all_controls.toggled.connect(self._on_toggle_snow_all_controls)

        self._blackhole_menu = self._winter_menu.addMenu("RMB Black Hole")
        self._blackhole_menu.setEnabled(snow_default)
        self.act_blackhole_snow = self._blackhole_menu.addAction("Enable RMB Black Hole")
        self.act_blackhole_snow.setCheckable(True)
        bh_default = self._load_ui_bool("winter_snowfall_blackhole", False)
        self.act_blackhole_snow.setChecked(bh_default)
        self.act_blackhole_snow.setStatusTip(
            "Hold Right Mouse Button to pull snow into a mini black hole and sling it on release"
        )
        self.act_blackhole_snow.toggled.connect(self._on_toggle_blackhole_snow)

        self.act_ascend_blackhole = self._blackhole_menu.addAction("Ascend Black Hole")
        self.act_ascend_blackhole.setCheckable(True)
        self.act_ascend_blackhole.setChecked(self._load_ui_bool("winter_snowfall_blackhole_ascend", False))
        self.act_ascend_blackhole.setEnabled(bh_default)
        self.act_ascend_blackhole.setStatusTip(
            "Infinite pull range across the entire window, stronger gravity, and omnidirectional snow burst on release"
        )
        self.act_ascend_blackhole.toggled.connect(self._on_toggle_ascend_blackhole)
        settings_menu.addSeparator()
        panels_menu = settings_menu.addMenu("Panels / Tabs")
        act_preset_simple = panels_menu.addAction("Simple View (4 Core Tabs)")
        act_preset_simple.setStatusTip("Show only Timeline, Behavior Map, Processes, and Network")
        act_preset_simple.triggered.connect(lambda: self._apply_tab_preset(pro=False))
        act_preset_pro = panels_menu.addAction("Show All Pro Tabs (8 Tabs)")
        act_preset_pro.setStatusTip("Show all beginner + Pro tabs (Detections, Files & Reg, Memory, Diff & Sandbox)")
        act_preset_pro.triggered.connect(lambda: self._apply_tab_preset(pro=True))
        panels_menu.addSeparator()

        saved_vis = self._load_saved_tab_visibility()
        self._tab_toggle_actions: list[Any] = []
        for t_idx in range(self.telemetry_tabs.count()):
            tab_title = self.telemetry_tabs.tabText(t_idx).replace("&&", "&")
            is_pro = t_idx >= 4
            menu_label = f"{tab_title} (Pro)" if is_pro else tab_title
            default_vis = (t_idx < 4)
            visible = bool(saved_vis.get(str(t_idx), default_vis)) if t_idx > 0 else True
            act_tab = panels_menu.addAction(menu_label)
            act_tab.setCheckable(True)
            act_tab.setChecked(visible)
            if t_idx == 0:
                act_tab.setEnabled(False)
                act_tab.setStatusTip("Primary Timeline & Verdict tab stays pinned")
            else:
                act_tab.setStatusTip(f"Show or hide the {tab_title} tab")
                act_tab.toggled.connect(lambda checked, idx=t_idx: self._on_toggle_tab_visible(idx, checked))
            self._tab_toggle_actions.append(act_tab)
            if hasattr(self.telemetry_tabs, "setTabVisible"):
                self.telemetry_tabs.setTabVisible(t_idx, visible)

        self.act_show_vt_buttons = settings_menu.addAction("Show VirusTotal Quick Buttons")
        self.act_show_vt_buttons.setCheckable(True)
        self.act_show_vt_buttons.setChecked(self._load_show_vt_buttons())
        self.act_show_vt_buttons.setStatusTip("Show or hide VT API Scan and VT Web buttons in Quick Actions")
        self.act_show_vt_buttons.toggled.connect(self._on_toggle_vt_buttons)

        self.act_always_unlimited = settings_menu.addAction("Always Unlimited Time")
        self.act_always_unlimited.setCheckable(True)
        always_unlim = self._load_ui_bool("always_unlimited_timeout", True)
        self.act_always_unlimited.setChecked(always_unlim)
        self.act_always_unlimited.setStatusTip(
            "Default session timeout to Unlimited on startup (you can still pick a timed limit manually per run)"
        )
        self.act_always_unlimited.toggled.connect(self._on_toggle_always_unlimited)
        if always_unlim:
            self.timeout_combo.setCurrentIndex(0)
        else:
            self._restore_saved_timeout()
        self.timeout_combo.currentIndexChanged.connect(self._on_timeout_combo_changed)

        prot_menu = settings_menu.addMenu("Protection Rules")
        self.act_zip_bomb_guard = prot_menu.addAction("Zip-Bomb Pre-Launch Guard")
        self.act_zip_bomb_guard.setCheckable(True)
        self.act_zip_bomb_guard.setChecked(self._load_ui_bool("zip_bomb_guard_enabled", True))
        self.act_zip_bomb_guard.setStatusTip("Inspect ZIP archive headers before launch and warn on possible zip bombs")
        self.act_zip_bomb_guard.toggled.connect(
            lambda checked: self._save_ui_bool("zip_bomb_guard_enabled", checked)
        )

        self.act_autokill_ransomware = prot_menu.addAction("Auto-Kill All Target Processes on Ransomware / Flood")
        self.act_autokill_ransomware.setCheckable(True)
        self.act_autokill_ransomware.setChecked(self._load_ui_bool("auto_kill_on_ransomware", False))
        self.act_autokill_ransomware.setStatusTip(
            "Automatically freeze, dump, and kill the entire target process tree on rapid file-encryption/flood bursts"
        )
        self.act_autokill_ransomware.toggled.connect(
            lambda checked: self._save_ui_bool("auto_kill_on_ransomware", checked)
        )

        self.act_autokill_malicious = prot_menu.addAction("Auto-Kill All Target Processes on Malicious Verdict")
        self.act_autokill_malicious.setCheckable(True)
        self.act_autokill_malicious.setChecked(self._load_ui_bool("auto_kill_on_malicious", False))
        self.act_autokill_malicious.setStatusTip(
            "Automatically freeze, dump, and kill the entire target process tree as soon as verdict reaches MALICIOUS"
        )
        self.act_autokill_malicious.toggled.connect(
            lambda checked: self._save_ui_bool("auto_kill_on_malicious", checked)
        )

        prot_menu.addSeparator()
        self.act_quarantine_dropped = prot_menu.addAction("Quarantine Dropped Files (.quarantine + infected ZIP)")
        self.act_quarantine_dropped.setCheckable(True)
        self.act_quarantine_dropped.setChecked(self._load_ui_bool("quarantine_dropped_files", True))
        self.act_quarantine_dropped.setStatusTip(
            "Automatically save copies of dropped executables/scripts as .quarantine and password-protected ZIP (pw: infected)"
        )
        self.act_quarantine_dropped.toggled.connect(
            lambda checked: self._save_ui_bool("quarantine_dropped_files", checked)
        )

        self.act_fake_net = prot_menu.addAction("Simulated Fake Internet (INetSim-Lite)")
        self.act_fake_net.setCheckable(True)
        self.act_fake_net.setChecked(self._load_ui_bool("fake_net_enabled", False))
        self.act_fake_net.setStatusTip(
            "Run a local HTTP decoy proxy that answers malware C2 requests with 200 OK and alerts when malware is fooled"
        )
        self.act_fake_net.toggled.connect(
            lambda checked: self._save_ui_bool("fake_net_enabled", checked)
        )

        self.act_sandbox_cloak = prot_menu.addAction("Sandbox Anti-Fingerprint Cloak (VM Only)")
        self.act_sandbox_cloak.setCheckable(True)
        self.act_sandbox_cloak.setChecked(self._load_ui_bool("sandbox_cloak_enabled", True))
        self.act_sandbox_cloak.setStatusTip(
            "Inside Windows Sandbox only, spoof default WDAGUtilityAccount env vars for target processes to deter naive anti-VM exits"
        )
        self.act_sandbox_cloak.toggled.connect(
            lambda checked: self._save_ui_bool("sandbox_cloak_enabled", checked)
        )

        settings_menu.addSeparator()
        act_ctx = settings_menu.addAction("Explorer Context Menu...")
        act_ctx.setStatusTip("Configure Windows Explorer right-click options (VirusTotal, Send to Samples)")
        act_ctx.triggered.connect(self._on_context_menu_setup_clicked)

        settings_menu.addSeparator()
        self.act_check_updates = settings_menu.addAction("Check for Updates...")
        self.act_check_updates.setStatusTip("Check GitHub Releases for a newer VoidBox version")
        self.act_check_updates.triggered.connect(lambda: self._start_update_check(manual=True))

        self.act_auto_update_check = settings_menu.addAction("Check for Updates on Startup")
        self.act_auto_update_check.setCheckable(True)
        self.act_auto_update_check.setChecked(self._load_ui_bool("check_updates_on_startup", True))
        self.act_auto_update_check.setStatusTip("Automatically check GitHub Releases once when VoidBox starts")
        self.act_auto_update_check.toggled.connect(
            lambda checked: self._save_ui_bool("check_updates_on_startup", checked)
        )

        self.act_update_sound = settings_menu.addAction("Update Notification Sound")
        self.act_update_sound.setCheckable(True)
        self.act_update_sound.setChecked(self._load_ui_bool("update_notification_sound", True))
        self.act_update_sound.setStatusTip("Play a subtle system sound when a new VoidBox update is found")
        self.act_update_sound.toggled.connect(
            lambda checked: self._save_ui_bool("update_notification_sound", checked)
        )

        settings_menu.addSeparator()
        self.act_report_bug = settings_menu.addAction("Found a bug?")
        self.act_report_bug.setStatusTip("Open VoidBox GitHub Issues to report a bug or suggest a feature")
        self.act_report_bug.triggered.connect(
            lambda: QDesktopServices.openUrl(QUrl("https://github.com/ParityLock/VoidBox/issues"))
        )

    @staticmethod
    def _load_ui_bool(key: str, default: bool = True) -> bool:
        try:
            from voidbox.gui.vt_widget import _load_ui_settings

            return bool(_load_ui_settings().get(key, default))
        except Exception:
            return default

    @staticmethod
    def _save_ui_bool(key: str, value: bool) -> None:
        try:
            from voidbox.gui.vt_widget import _save_ui_settings

            _save_ui_settings({key: bool(value)})
        except Exception:
            pass

    @classmethod
    def _load_show_vt_buttons(cls) -> bool:
        return cls._load_ui_bool("show_vt_quick_buttons", True)

    def _safe_emit(self, signal: Any, *args: Any) -> None:
        if getattr(self, "_closed", False):
            return
        try:
            signal.emit(*args)
        except RuntimeError:
            self._closed = True

    def _start_update_check(self, manual: bool = False) -> None:
        if manual and self.statusBar() is not None:
            self.statusBar().showMessage("Checking GitHub Releases for updates...", 4000)

        def _worker() -> None:
            from voidbox import __version__
            from voidbox.core.update_checker import check_latest_github_release

            try:
                res = check_latest_github_release(__version__)
            except Exception as exc:
                res = {"status": "error", "current": __version__, "error": str(exc)}
            self._safe_emit(self._update_check_done, res, manual)

        threading.Thread(target=_worker, name="VoidBox-UpdateCheck", daemon=True).start()

    def _on_update_check_done(self, res: dict[str, Any], manual: bool) -> None:
        status = str(res.get("status", "error"))
        current = str(res.get("current", ""))
        latest = str(res.get("latest", ""))
        url = str(res.get("url", "https://github.com/ParityLock/VoidBox/releases"))

        if status == "update_available":
            if self.statusBar() is not None:
                self.statusBar().showMessage(f"Update available: VoidBox {latest}", 8000)
            if self._load_ui_bool("update_notification_sound", True):
                try:
                    import winsound

                    winsound.MessageBeep(winsound.MB_ICONASTERISK)
                except Exception:
                    pass
            dlg = QDialog(self)
            dlg.setWindowTitle(f"VoidBox Update Available - {latest}")
            dlg.resize(600, 450)
            dlg.setStyleSheet(get_active_qss())
            QTimer.singleShot(0, lambda: apply_windows_titlebar_theme(dlg))
            d_lay = QVBoxLayout(dlg)
            d_lay.setContentsMargins(14, 14, 14, 14)
            d_lay.setSpacing(10)

            hdr = QLabel(f"VoidBox {latest} is available (installed: v{current.lstrip('v')}).")
            hdr_font = QFont("Segoe UI", 11, QFont.Bold)
            hdr.setFont(hdr_font)
            d_lay.addWidget(hdr)

            sub = QLabel("What's new (from CHANGELOG.md):")
            sub.setObjectName("MutedLabel")
            d_lay.addWidget(sub)

            changelog_box = QTextBrowser()
            changelog_box.setReadOnly(True)
            changelog_box.setOpenExternalLinks(True)
            changelog_txt = str(res.get("changelog") or res.get("notes") or "").strip()
            changelog_box.setHtml(
                _markdown_to_themed_html(
                    changelog_txt or f"Release {latest} is ready on GitHub Releases:\n{url}",
                    get_active_theme(),
                )
            )
            d_lay.addWidget(changelog_box, 1)

            btn_row = QHBoxLayout()
            btn_row.addStretch(1)
            btn_later = self._make_button("Later", "Dismiss this update reminder")
            btn_open = self._make_button("Open Release Page", f"Open {url} in your browser")
            already_staged = (
                self._staged_update is not None
                and str(self._staged_update.get("latest") or "") == latest
            )
            btn_update = self._make_button(
                f"Restart to {latest}" if already_staged else "Update Now",
                (
                    f"VoidBox {latest} is already downloaded and verified -- restart now to apply"
                    if already_staged
                    else f"Download VoidBox {latest} in the background (progress shown in the bottom status bar) and restart when ready"
                ),
                "primary",
            )
            can_auto_update = already_staged or bool(res.get("asset_url") or res.get("zipball_url"))
            btn_update.setEnabled(can_auto_update and not self._update_downloading)

            action_choice = [""]

            def _choose_open() -> None:
                action_choice[0] = "open"
                dlg.accept()

            def _choose_update() -> None:
                action_choice[0] = "update"
                dlg.accept()

            btn_later.clicked.connect(dlg.reject)
            btn_open.clicked.connect(_choose_open)
            btn_update.clicked.connect(_choose_update)

            btn_row.addWidget(btn_later)
            btn_row.addWidget(btn_open)
            btn_row.addWidget(btn_update)
            d_lay.addLayout(btn_row)

            try:
                dlg.exec_()
            finally:
                dlg.deleteLater()

            if action_choice[0] == "open":
                QDesktopServices.openUrl(QUrl(url))
            elif action_choice[0] == "update":
                if already_staged:
                    self._on_restart_to_update_clicked()
                else:
                    self._start_background_update(res)
            return

        if not manual:
            return

        if status == "up_to_date":
            if self.statusBar() is not None:
                self.statusBar().showMessage(f"VoidBox v{current.lstrip('v')} is up to date.", 5000)
            QMessageBox.information(
                self,
                "No Updates Available",
                f"You are already running the latest version of VoidBox (v{current.lstrip('v')}).",
            )
        else:
            err = str(res.get("error") or "Unable to reach GitHub API")
            if self.statusBar() is not None:
                self.statusBar().showMessage(f"Update check failed: {err}", 5000)
            QMessageBox.warning(
                self,
                "Update Check Failed",
                f"Could not check GitHub Releases:\n{err}\n\nYou can check manually at:\n{url}",
            )

    def _start_background_update(self, res: dict[str, Any]) -> None:
        """Download and verify a release in the background while showing progress in the bottom status bar."""
        if self._update_downloading:
            return
        latest = str(res.get("latest") or "update").strip()
        self._update_target_version = latest
        self._update_release_url = str(res.get("url") or "https://github.com/ParityLock/VoidBox/releases")
        self._staged_update = None
        self._update_cancel_requested = False
        self._update_downloading = True

        self._update_tray_label.setText(f"Downloading {latest}...")
        self._update_tray_bar.setRange(0, 100)
        self._update_tray_bar.setValue(0)
        self._update_tray_bar.setVisible(True)
        self._btn_update_restart.setVisible(False)
        self._btn_update_cancel.setText("Cancel")
        self._btn_update_cancel.setVisible(True)
        self._update_tray.setVisible(True)
        if self.statusBar() is not None:
            self.statusBar().showMessage(f"Downloading VoidBox {latest} in the background...", 5000)

        def _dl_worker() -> None:
            from voidbox.core.update_checker import download_and_stage_update

            try:
                staged = download_and_stage_update(
                    res,
                    app_dir=get_app_dir(),
                    on_progress=lambda d, t, s: self._safe_emit(
                        self._update_dl_progress, int(d), int(t), str(s)
                    ),
                    cancel_check=lambda: self._update_cancel_requested,
                )
            except Exception as exc:
                staged = {"ok": False, "error": str(exc)}
            self._safe_emit(self._update_dl_done, staged)

        threading.Thread(target=_dl_worker, name="VoidBox-SelfUpdate", daemon=True).start()

    def _on_bg_update_progress(self, downloaded: int, total: int, stage: str) -> None:
        if not self._update_downloading:
            return
        ver = self._update_target_version or "update"
        if total > 0:
            pct = max(0, min(100, int((downloaded * 100) / total)))
            self._update_tray_bar.setRange(0, 100)
            self._update_tray_bar.setValue(pct)
            if total > 10000:
                mb_d = downloaded / (1024 * 1024)
                mb_t = total / (1024 * 1024)
                self._update_tray_label.setText(f"Downloading {ver}: {mb_d:.1f}/{mb_t:.1f} MB ({pct}%)")
            else:
                self._update_tray_label.setText(f"{stage} ({pct}%)")
        else:
            self._update_tray_bar.setRange(0, 0)
            self._update_tray_label.setText(f"{stage}")

    def _on_bg_update_finished(self, staged: dict[str, Any]) -> None:
        self._update_downloading = False
        ver = self._update_target_version or "update"
        if not staged.get("ok"):
            err_msg = str(staged.get("error") or "Unknown update error")
            self._update_tray.setVisible(False)
            if self._update_cancel_requested:
                if self.statusBar() is not None:
                    self.statusBar().showMessage("Update download cancelled.", 4000)
            else:
                if self.statusBar() is not None:
                    self.statusBar().showMessage(f"Update failed: {err_msg}", 6000)
                QMessageBox.warning(
                    self,
                    "Update Failed",
                    f"Could not complete automatic update:\n{err_msg}\n\nYou can download manually from:\n{self._update_release_url}",
                )
            return

        self._staged_update = staged
        self._update_tray_bar.setVisible(False)
        self._update_tray_label.setText(f"VoidBox {ver} ready")
        self._btn_update_restart.setText(f"Restart to {ver}")
        self._btn_update_restart.setVisible(True)
        self._btn_update_cancel.setText("Later")
        self._btn_update_cancel.setVisible(True)
        self._update_tray.setVisible(True)
        if self.statusBar() is not None:
            self.statusBar().showMessage(
                f"VoidBox {ver} downloaded & SHA-256 verified. Click 'Restart to {ver}' whenever you're ready.",
                10000,
            )

    def _on_restart_to_update_clicked(self) -> None:
        staged = self._staged_update
        if not staged:
            return
        try:
            snap = self.controller.get_session_snapshot() or {}
            if bool(snap.get("running", False)):
                ans = QMessageBox.question(
                    self,
                    "Stop Active Session?",
                    "An analysis session is currently running.\n\n"
                    "Stop the session and restart VoidBox into the new version?",
                    QMessageBox.Yes | QMessageBox.Cancel,
                    QMessageBox.Yes,
                )
                if ans != QMessageBox.Yes:
                    return
                self.controller.stop_session()
        except Exception:
            pass

        from voidbox.core.update_checker import launch_staged_update

        try:
            launched = launch_staged_update(staged)
        except Exception as exc:
            QMessageBox.warning(self, "Restart Failed", f"Could not launch updater:\n{exc}")
            return
        if launched:
            self._btn_update_restart.setEnabled(False)
            self._update_tray_label.setText("Restarting...")
            QTimer.singleShot(120, self._quit_for_update)

    def _on_cancel_or_dismiss_update(self) -> None:
        if self._update_downloading:
            self._update_cancel_requested = True
            self._update_tray_label.setText("Cancelling...")
        else:
            self._update_tray.setVisible(False)

    def _on_toggle_vt_buttons(self, visible: bool) -> None:
        self.btn_vt_scan.setVisible(bool(visible))
        self.btn_vt_web.setVisible(bool(visible))
        try:
            from voidbox.gui.vt_widget import _save_ui_settings

            _save_ui_settings({"show_vt_quick_buttons": bool(visible)})
        except Exception:
            pass

    def _on_toggle_always_unlimited(self, enabled: bool) -> None:
        self._save_ui_bool("always_unlimited_timeout", bool(enabled))
        if enabled:
            self.timeout_combo.setCurrentIndex(0)

    def _on_timeout_combo_changed(self, _index: int) -> None:
        if not self.act_always_unlimited.isChecked():
            try:
                from voidbox.gui.vt_widget import _save_ui_settings

                _save_ui_settings({"last_timeout_seconds": int(self.timeout_combo.currentData() or 0)})
            except Exception:
                pass

    def _restore_saved_timeout(self) -> None:
        try:
            from voidbox.gui.vt_widget import _load_ui_settings

            saved = _load_ui_settings().get("last_timeout_seconds")
            if saved is not None:
                idx = self.timeout_combo.findData(int(saved))
                if idx >= 0:
                    self.timeout_combo.setCurrentIndex(idx)
        except Exception:
            pass

    def _load_saved_tab_visibility(self) -> dict[str, bool]:
        try:
            from voidbox.gui.vt_widget import _load_ui_settings

            raw = _load_ui_settings().get("visible_tabs")
            if isinstance(raw, dict):
                return {str(k): bool(v) for k, v in raw.items()}
        except Exception:
            pass
        return {}

    def _save_tab_visibility(self) -> None:
        try:
            from voidbox.gui.vt_widget import _save_ui_settings

            vis = {str(i): bool(act.isChecked()) for i, act in enumerate(self._tab_toggle_actions)}
            _save_ui_settings({"visible_tabs": vis})
        except Exception:
            pass

    def _apply_tab_preset(self, pro: bool) -> None:
        for i, act in enumerate(self._tab_toggle_actions):
            if i == 0:
                continue
            target_vis = True if pro else (i < 4)
            act.setChecked(target_vis)
        self._save_tab_visibility()

    def _on_toggle_tab_visible(self, tab_index: int, visible: bool) -> None:
        if hasattr(self.telemetry_tabs, "setTabVisible"):
            self.telemetry_tabs.setTabVisible(tab_index, bool(visible))
        self._save_tab_visibility()

    def _set_open_logs_highlight(self, highlighted: bool) -> None:
        if highlighted:
            self.btn_open_logs.setStyleSheet(
                "QPushButton { border: 1px solid #38bdf8; background-color: rgba(56, 189, 248, 0.16); }"
                "QPushButton:hover { border: 1px solid #7dd3fc; background-color: rgba(56, 189, 248, 0.26); }"
            )
        else:
            self.btn_open_logs.setStyleSheet("")

    def _on_vt_scan_clicked(self) -> None:
        from voidbox.gui.vt_widget import VirusTotalMiniWindow

        raw = self.file_path_edit.text().strip()
        p = Path(raw) if raw else None
        if p is None or not p.is_file():
            QMessageBox.information(
                self,
                "Select Target File",
                "Choose an existing file in Target & Launch first to scan it with VirusTotal.",
            )
            return
        win = VirusTotalMiniWindow(p)
        win.show()
        self._vt_windows = [w for w in self._vt_windows if w.isVisible()]
        self._vt_windows.append(win)

    def _on_vt_web_clicked(self) -> None:
        from voidbox.gui.vt_widget import open_url_in_mini_browser

        open_url_in_mini_browser("https://www.virustotal.com/gui/home/upload")

    def _on_context_menu_setup_clicked(self) -> None:
        from voidbox.gui.context_menu_setup import ContextMenuSetupDialog

        dlg = ContextMenuSetupDialog(self)
        dlg.exec_()

    def _on_rules_editor_clicked(self) -> None:
        from voidbox.gui.rules_editor import RulesEditorDialog

        dlg = RulesEditorDialog(self.controller, self)
        dlg.exec_()

    def _on_reload_yara_clicked(self) -> None:
        reloader = getattr(self.controller, "reload_yara_and_rules", None)
        if not callable(reloader):
            return
        try:
            y_cnt, c_cnt = reloader()
            if self.statusBar() is not None:
                self.statusBar().showMessage(
                    f"Reloaded {y_cnt} YARA rule(s) and {c_cnt} custom heuristic rule(s).", 5000
                )
        except Exception as exc:
            QMessageBox.warning(self, "Reload Error", f"Failed to reload rules:\n{exc}")

    def _on_open_pcap_clicked(self) -> None:
        p = self._current_pcap_path
        if p and Path(p).is_file():
            QDesktopServices.openUrl(QUrl.fromLocalFile(p))
            return
        QMessageBox.information(
            self,
            "No PCAP Captured Yet",
            "No capture_lite.pcap artifact is available for the current session yet.",
        )

    def _on_open_quarantine_clicked(self) -> None:
        qdir = self._current_quarantine_dir
        if qdir and Path(qdir).is_dir():
            QDesktopServices.openUrl(QUrl.fromLocalFile(qdir))
            return
        QMessageBox.information(
            self,
            "Quarantine Folder Empty",
            "No dropped files have been quarantined in this session yet.",
        )

    def _on_vt_quarantine_clicked(self) -> None:
        row = self.quarantine_table.currentRow()
        if row < 0:
            QMessageBox.information(
                self,
                "Select Quarantined File",
                "Select a row in the Quarantined Dropped Files table first.",
            )
            return
        item = self.quarantine_table.item(row, 0)
        qpath = str(item.data(Qt.UserRole) or "") if item is not None else ""
        if not qpath or not Path(qpath).is_file():
            QMessageBox.warning(
                self,
                "Quarantined File Missing",
                "The quarantined artifact file is no longer present on disk.",
            )
            return
        from voidbox.gui.vt_widget import VirusTotalMiniWindow

        win = VirusTotalMiniWindow(Path(qpath))
        win.show()
        self._vt_windows = [w for w in self._vt_windows if w.isVisible()]
        self._vt_windows.append(win)

    def _on_open_previous_report_clicked(self) -> None:
        try:
            snap = self.controller.get_session_snapshot() or {}
            if bool(snap.get("running", False)):
                QMessageBox.information(
                    self,
                    "Session Running",
                    "Stop the active analysis session before loading a previous report.",
                )
                return
        except Exception:
            pass
        start_dir = ""
        try:
            dirs = self.controller.get_report_dirs()
            if dirs:
                start_dir = dirs[0]
        except Exception:
            pass
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Open Previous VoidBox Report (report.json)",
            start_dir,
            "VoidBox JSON Reports (report.json *.json);;All Files (*)",
        )
        if not path:
            return
        ok = self.load_saved_report_json(path)
        if not ok:
            QMessageBox.warning(
                self,
                "Invalid Report File",
                f"Could not load a valid VoidBox session from:\n{path}",
            )

    def load_saved_report_json(self, report_path: str | Path) -> bool:
        """Load a previously exported report.json and populate all GUI views + Behavior Map."""
        import json as _json

        p = Path(report_path)
        if not p.is_file():
            return False
        try:
            raw = _json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return False
        if not isinstance(raw, dict) or "session_id" not in raw:
            return False

        # Validate top-level scalar fields BEFORE mutating UI or entering replay mode
        try:
            sid = str(raw.get("session_id") or p.parent.name)
            verdict = _coerce_verdict(raw.get("final_verdict", VerdictStatus.IDLE))
            score = int(raw.get("final_score", 0) or 0)
            reason = str(raw.get("verdict_reason") or "")
            duration_ms = float(raw.get("duration_ms", 0.0) or 0.0)
            is_admin = bool(raw.get("is_admin", False))
            is_sandbox = bool(raw.get("is_sandbox", False))
            raw_fake = raw.get("fake_net_requests")
            fake_reqs = [r for r in raw_fake if isinstance(r, dict)] if isinstance(raw_fake, list) else []
        except Exception:
            return False

        try:
            return self._apply_loaded_report_dict(
                raw, p, sid, verdict, score, reason, duration_ms, is_admin, is_sandbox, fake_reqs
            )
        except Exception:
            self._replay_mode = False
            self._replayed_summary = None
            return False

    def _apply_loaded_report_dict(
        self,
        raw: dict[str, Any],
        p: Path,
        sid: str,
        verdict: VerdictStatus,
        score: int,
        reason: str,
        duration_ms: float,
        is_admin: bool,
        is_sandbox: bool,
        fake_reqs: list[dict[str, Any]],
    ) -> bool:
        from voidbox.core.behavior_graph import build_behavior_graph
        from voidbox.core.models import SessionSummary

        self._replay_mode = True
        self._clear_session_views()

        self._last_session_id = sid
        self.session_status_label.setText(f"Session (Loaded): {sid}")

        self.verdict_banner.update_state(
            verdict=verdict,
            score=score,
            reason=f"[LOADED REPORT] {reason}" if reason else "[LOADED REPORT]",
            elapsed_ms=duration_ms,
            remaining_s=None,
            is_admin=is_admin,
            is_sandbox=is_sandbox,
            frozen=False,
            fake_net_active=bool(fake_reqs),
            fake_net_fooled=len(fake_reqs),
        )

        # Reconstruct dataclasses for views and Behavior Map
        transitions = [
            VerdictTransition(
                elapsed_ms=float(t.get("elapsed_ms", 0.0) or 0.0),
                timestamp_iso=str(t.get("timestamp_iso", "")),
                from_status=_coerce_verdict(t.get("from_status", "IDLE")),
                to_status=_coerce_verdict(t.get("to_status", "IDLE")),
                score=int(t.get("score", 0) or 0),
                reason=str(t.get("reason", "")),
                rule_id=str(t.get("rule_id", "")),
            )
            for t in (raw.get("transitions") or [])
            if isinstance(t, dict)
        ]
        hits = [
            HeuristicHit(
                rule_id=str(h.get("rule_id", "")),
                title=str(h.get("title", "")),
                verdict_tier=_coerce_verdict(h.get("verdict_tier", "IDLE")),
                score_delta=int(h.get("score_delta", 0) or 0),
                first_seen_ms=float(h.get("first_seen_ms", 0.0) or 0.0),
                occurrences=int(h.get("occurrences", 1) or 1),
                evidence=str(h.get("evidence", "")),
                pid=h.get("pid"),
                mitre_id=str(h.get("mitre_id", "")),
                mitre_tactic=str(h.get("mitre_tactic", "")),
            )
            for h in (raw.get("heuristic_hits") or [])
            if isinstance(h, dict)
        ]
        processes = [
            ProcessInfo(
                pid=int(pr.get("pid", 0) or 0),
                ppid=int(pr.get("ppid", 0) or 0),
                name=str(pr.get("name", "")),
                exe_path=str(pr.get("exe_path", "")),
                cmdline=str(pr.get("cmdline", "")),
                status=str(pr.get("status", "exited")),
                spawned_ms=float(pr.get("spawned_ms", 0.0) or 0.0),
                exited_ms=pr.get("exited_ms"),
                exit_code=pr.get("exit_code"),
            )
            for pr in (raw.get("processes") or [])
            if isinstance(pr, dict)
        ]
        connections = [
            NetworkConnInfo(
                key=str(c.get("key", "")),
                pid=int(c.get("pid", 0) or 0),
                process_name=str(c.get("process_name", "")),
                protocol=str(c.get("protocol", "TCP")),
                local_ip=str(c.get("local_ip", "")),
                local_port=int(c.get("local_port", 0) or 0),
                remote_ip=str(c.get("remote_ip", "")),
                remote_port=int(c.get("remote_port", 0) or 0),
                domain=str(c.get("domain", "")),
                state=str(c.get("state", "")),
                blocked=bool(c.get("blocked", False)),
            )
            for c in (raw.get("connections") or [])
            if isinstance(c, dict)
        ]
        dns_queries = [
            DnsQueryInfo(
                domain=str(d.get("domain", "")),
                record_type=str(d.get("record_type", "")),
                resolved_ips=list(d.get("resolved_ips") or []),
                first_seen_ms=float(d.get("first_seen_ms", 0.0) or 0.0),
                pid=d.get("pid"),
                process_name=str(d.get("process_name", "")),
            )
            for d in (raw.get("dns_queries") or [])
            if isinstance(d, dict)
        ]
        events = [
            TelemetryEvent(
                event_id=int(ev.get("event_id", idx) or idx),
                timestamp_iso=str(ev.get("timestamp_iso", "")),
                elapsed_ms=float(ev.get("elapsed_ms", 0.0) or 0.0),
                category=_coerce_category(ev.get("category", "SYSTEM")),
                severity=_coerce_severity(ev.get("severity", "INFO")),
                pid=ev.get("pid"),
                process_name=str(ev.get("process_name", "")),
                action=str(ev.get("action", "")),
                target=str(ev.get("target", "")),
                summary=str(ev.get("summary", "")),
                details=dict(ev.get("details") or {}),
            )
            for idx, ev in enumerate(raw.get("events") or [], start=1)
            if isinstance(ev, dict)
        ]

        raw_meta = raw.get("metadata")
        metadata: Optional[TargetMetadata] = None
        if isinstance(raw_meta, dict):
            try:
                mode_val = TargetMode(str(raw_meta.get("mode", "FILE")))
            except Exception:
                mode_val = TargetMode.FILE
            metadata = TargetMetadata(
                mode=mode_val,
                display_name=str(raw_meta.get("display_name", "")),
                path=str(raw_meta.get("path", "")),
                file_size_bytes=int(raw_meta.get("file_size_bytes", 0) or 0),
                extension=str(raw_meta.get("extension", "")),
                created_iso=str(raw_meta.get("created_iso", "")),
                modified_iso=str(raw_meta.get("modified_iso", "")),
                command_line=str(raw_meta.get("command_line", "")),
                pe_info=dict(raw_meta.get("pe_info") or {}),
                winr_deobfuscated=dict(raw_meta.get("winr_deobfuscated") or {}),
                notes=list(raw_meta.get("notes") or []),
            )

        raw_diff = raw.get("system_diff")
        sys_diff: Optional[SystemDiff] = None
        if isinstance(raw_diff, dict):
            sys_diff = SystemDiff(
                new_processes=list(raw_diff.get("new_processes") or []),
                terminated_processes=list(raw_diff.get("terminated_processes") or []),
                new_network_endpoints=list(raw_diff.get("new_network_endpoints") or []),
                created_files=list(raw_diff.get("created_files") or []),
                modified_files=list(raw_diff.get("modified_files") or []),
                deleted_files=list(raw_diff.get("deleted_files") or []),
                registry_added=list(raw_diff.get("registry_added") or []),
                registry_modified=list(raw_diff.get("registry_modified") or []),
                registry_deleted=list(raw_diff.get("registry_deleted") or []),
            )

        yara_matches = list(raw.get("yara_matches") or [])
        tls_sni = list(raw.get("tls_sni_records") or [])
        qdir_candidate = p.parent / "quarantine"
        quarantined: list[dict[str, Any]] = []
        for raw_qf in (raw.get("quarantined_files") or []):
            if not isinstance(raw_qf, dict):
                continue
            qf = dict(raw_qf)
            orig_qp = str(qf.get("quarantine_path") or "")
            q_name = str(qf.get("quarantine_name") or "")
            if (not orig_qp or not Path(orig_qp).is_file()) and q_name:
                local_cand = qdir_candidate / q_name
                if local_cand.is_file():
                    qf["quarantine_path"] = str(local_cand)
            quarantined.append(qf)
        blocked_ips = [str(x) for x in (raw.get("blocked_ips") or []) if x]
        memory_dumps = [
            MemoryDumpResult(
                pid=int(m.get("pid", 0) or 0),
                process_name=str(m.get("process_name", "")),
                elapsed_ms=float(m.get("elapsed_ms", 0.0) or 0.0),
                bytes_scanned=int(m.get("bytes_scanned", 0) or 0),
                urls=list(m.get("urls") or []),
                ips=list(m.get("ips") or []),
                webhooks=list(m.get("webhooks") or []),
                commands=list(m.get("commands") or []),
                registry_paths=list(m.get("registry_paths") or []),
                file_paths=list(m.get("file_paths") or []),
                suspicious_apis=list(m.get("suspicious_apis") or []),
                evasion_strings=list(m.get("evasion_strings") or []),
                error=str(m.get("error", "")),
            )
            for m in (raw.get("memory_dumps") or [])
            if isinstance(m, dict)
        ]
        raw_ks = raw.get("kill_switch")
        ks_rec = KillSwitchRecord()
        if isinstance(raw_ks, dict) and raw_ks.get("triggered"):
            ks_rec = KillSwitchRecord(
                triggered=True,
                elapsed_ms=float(raw_ks.get("elapsed_ms", 0.0) or 0.0),
                timestamp_iso=str(raw_ks.get("timestamp_iso", "")),
                reason=str(raw_ks.get("reason", "")),
                offending_pid=raw_ks.get("offending_pid"),
                action_taken=str(raw_ks.get("action_taken", "")),
                remediated_policies=list(raw_ks.get("remediated_policies") or []),
            )
            pid_txt = f"PID {ks_rec.offending_pid}" if ks_rec.offending_pid is not None else "unknown PID"
            self.kill_switch_alert.setText(
                f"[SELF-PROTECT KILL-SWITCH TRIGGERED] {ks_rec.reason} | Action: {ks_rec.action_taken} | Offending: {pid_txt}"
            )
            self.kill_switch_alert.setVisible(True)

        self._current_pcap_path = str(raw.get("pcap_path") or "")
        if not self._current_pcap_path and (p.parent / "capture_lite.pcap").is_file():
            self._current_pcap_path = str(p.parent / "capture_lite.pcap")
        self._current_quarantine_dir = str(qdir_candidate) if qdir_candidate.is_dir() else ""
        self._replayed_report_dir = str(p.parent)

        self._ingest_events(events)
        self._sync_transitions_table(transitions)
        self._sync_hits_table(hits)
        self._sync_process_tree(processes)
        self._sync_metadata(metadata)
        self._sync_network_stream(connections, dns_queries, tls_sni, fake_reqs)
        self._sync_dns_table(dns_queries)
        self._sync_memory_dumps(memory_dumps)
        self._sync_system_diff(sys_diff)
        self._sync_yara_table(yara_matches)
        self._sync_sni_fakenet_table(tls_sni, fake_reqs, fake_net_active=False, fake_net_url="")
        self._sync_quarantine_table(quarantined)

        h_cnt = sum(1 for h in hits if h.score_delta > 0)
        net_cnt = len(connections) + len(tls_sni) + len(dns_queries) + len(fake_reqs)
        ev_summary = f"{h_cnt} heuristic(s) | {len(yara_matches)} YARA | {len(quarantined)} dropped | {net_cnt} net"
        self.verdict_banner.update_state(
            verdict=verdict,
            score=score,
            reason=f"[LOADED REPORT] {reason}" if reason else "[LOADED REPORT]",
            elapsed_ms=duration_ms,
            remaining_s=None,
            is_admin=is_admin,
            is_sandbox=is_sandbox,
            frozen=False,
            fake_net_active=bool(fake_reqs),
            fake_net_fooled=len(fake_reqs),
            evidence_summary=ev_summary,
        )

        summary = SessionSummary(
            session_id=sid,
            started_iso=str(raw.get("started_iso", "")),
            ended_iso=str(raw.get("ended_iso", "")),
            duration_ms=duration_ms,
            is_sandbox=is_sandbox,
            is_admin=is_admin,
            metadata=metadata,
            final_verdict=verdict,
            final_score=score,
            verdict_reason=reason,
            transitions=transitions,
            heuristic_hits=hits,
            processes=processes,
            connections=connections,
            dns_queries=dns_queries,
            memory_dumps=memory_dumps,
            system_diff=sys_diff,
            kill_switch=ks_rec,
            blocked_ips=blocked_ips,
            yara_matches=yara_matches,
            tls_sni_records=tls_sni,
            pcap_path=self._current_pcap_path,
            quarantined_files=quarantined,
            fake_net_requests=fake_reqs,
            events=events,
        )
        self._replayed_summary = summary
        self.behavior_map.load_graph(build_behavior_graph(summary))
        if self.statusBar() is not None:
            self.statusBar().showMessage(f"Loaded previous report: {p.name} ({sid})", 6000)
        return True

    def _get_snow_ledges(self) -> list[tuple[QWidget, float]]:
        if hasattr(self, "act_snow_all_controls") and self.act_snow_all_controls.isChecked():
            ledges: list[tuple[QWidget, float]] = [(self.verdict_banner, 12.0)]
            seen_ids: set[int] = {id(self.verdict_banner)}
            for w in self.findChildren((QPushButton, QLineEdit, QComboBox)):
                try:
                    if w.window() is not self:
                        continue
                except RuntimeError:
                    continue
                wid = id(w)
                if wid in seen_ids or not w.isVisible() or not w.isEnabled() or w.width() < 28:
                    continue
                seen_ids.add(wid)
                ledges.append((w, 7.5))
            return ledges
        return [
            (self.verdict_banner, 12.0),
            (self.btn_start, 8.0),
            (self.file_path_edit, 7.0),
            (self.btn_save_report, 7.0),
            (self.btn_open_logs, 7.0),
            (self.btn_blacklist, 7.0),
            (self.btn_rules, 7.0),
        ]

    def _install_delayed_splitter_hover(self) -> None:
        """Reveal splitter resize handles only when the cursor rests near them (~260ms)."""
        from PyQt5.QtCore import QObject

        class _SplitterHoverFilter(QObject):
            def __init__(self, handle: QWidget) -> None:
                super().__init__(handle)
                self._handle = handle
                self._timer = QTimer(self)
                self._timer.setSingleShot(True)
                self._timer.setInterval(260)
                self._timer.timeout.connect(self._reveal)

            def _set_reveal(self, on: bool) -> None:
                if bool(self._handle.property("hoverReveal")) == on:
                    return
                self._handle.setProperty("hoverReveal", on)
                style = self._handle.style()
                if style is not None:
                    style.unpolish(self._handle)
                    style.polish(self._handle)
                self._handle.update()

            def _reveal(self) -> None:
                self._set_reveal(True)

            def eventFilter(self, obj: object, event: QEvent) -> bool:  # noqa: N802
                if obj is self._handle and event is not None:
                    et = event.type()
                    if et == QEvent.Enter:
                        self._timer.start()
                    elif et in (QEvent.Leave, QEvent.MouseButtonRelease):
                        self._timer.stop()
                        self._set_reveal(False)
                    elif et == QEvent.MouseButtonPress:
                        self._timer.stop()
                        self._set_reveal(True)
                return False

        for splitter in self.findChildren(QSplitter):
            for idx in range(1, splitter.count()):
                handle = splitter.handle(idx)
                if handle is not None:
                    flt = _SplitterHoverFilter(handle)
                    handle.installEventFilter(flt)

    def _on_toggle_winter_snowfall(self, enabled: bool) -> None:
        self._save_ui_bool("winter_snowfall_enabled", bool(enabled))
        self.act_faster_snow.setEnabled(bool(enabled))
        self.act_mouse_wind.setEnabled(bool(enabled))
        self.act_snow_accumulate.setEnabled(bool(enabled))
        self.act_snow_all_controls.setEnabled(bool(enabled) and self.act_snow_accumulate.isChecked())
        self._blackhole_menu.setEnabled(bool(enabled))
        if hasattr(self, "snow_overlay") and self.snow_overlay is not None:
            self.snow_overlay.set_snow_enabled(bool(enabled))

    def _on_toggle_faster_snow(self, faster: bool) -> None:
        self._save_ui_bool("winter_snowfall_faster", bool(faster))
        if hasattr(self, "snow_overlay") and self.snow_overlay is not None:
            self.snow_overlay.set_faster_snow(bool(faster))

    def _on_toggle_mouse_wind(self, enabled: bool) -> None:
        self._save_ui_bool("winter_snowfall_mouse_wind", bool(enabled))
        if hasattr(self, "snow_overlay") and self.snow_overlay is not None:
            self.snow_overlay.set_mouse_wind_enabled(bool(enabled))

    def _on_toggle_snow_accumulate(self, enabled: bool) -> None:
        self._save_ui_bool("winter_snowfall_accumulate", bool(enabled))
        self.act_snow_all_controls.setEnabled(bool(enabled) and self.act_winter_snowfall.isChecked())
        if hasattr(self, "snow_overlay") and self.snow_overlay is not None:
            self.snow_overlay.set_accumulate_enabled(bool(enabled))

    def _on_toggle_snow_all_controls(self, enabled: bool) -> None:
        self._save_ui_bool("winter_snowfall_all_controls", bool(enabled))
        if hasattr(self, "snow_overlay") and self.snow_overlay is not None:
            self.snow_overlay.refresh_ledges_now()

    def _on_toggle_blackhole_snow(self, enabled: bool) -> None:
        self._save_ui_bool("winter_snowfall_blackhole", bool(enabled))
        self.act_ascend_blackhole.setEnabled(bool(enabled))
        if hasattr(self, "snow_overlay") and self.snow_overlay is not None:
            self.snow_overlay.set_blackhole_enabled(bool(enabled))

    def _on_toggle_ascend_blackhole(self, ascend: bool) -> None:
        self._save_ui_bool("winter_snowfall_blackhole_ascend", bool(ascend))
        if hasattr(self, "snow_overlay") and self.snow_overlay is not None:
            self.snow_overlay.set_blackhole_ascend(bool(ascend))

    def _on_blackhole_used(self) -> None:
        if self._load_ui_bool("blackhole_hint_shown", False):
            return
        self._save_ui_bool("blackhole_hint_shown", True)
        try:
            bar = self.menuBar()
            rect = bar.actionGeometry(self._settings_menu_action)
            anchor_x = bar.x() + rect.center().x()
            anchor_y = bar.y() + bar.height() + 2
            self._blackhole_hint_bubble.show_hint(
                anchor_x,
                anchor_y,
                get_active_theme(),
                "You can disable Black Hole in Settings -> Themes -> Winter",
            )
        except Exception:
            pass

    def showEvent(self, event: Any) -> None:  # noqa: N802
        super().showEvent(event)
        apply_windows_titlebar_theme(self)
        if hasattr(self, "snow_overlay") and self.snow_overlay is not None:
            self.snow_overlay.sync_to_parent()
        if (
            not getattr(self, "_startup_dialogs_scheduled", False)
            and os.environ.get("QT_QPA_PLATFORM", "").lower() != "offscreen"
        ):
            self._startup_dialogs_scheduled = True
            if not self._load_ui_bool("first_run_setup_done", False):
                QTimer.singleShot(350, lambda: self._open_quick_setup_dialog(first_run=True))
            elif (
                hasattr(self, "act_winter_snowfall")
                and self.act_winter_snowfall.isChecked()
                and not self._load_ui_bool("snow_theme_hint_shown", False)
            ):
                QTimer.singleShot(850, self._show_winter_theme_hint)

    def _open_quick_setup_dialog(self, first_run: bool = False) -> None:
        """Compact first-run / quick settings dialog (Theme, Tabs, Winter Snowfall, Timeout, Updates)."""
        if first_run:
            self._save_ui_bool("first_run_setup_done", True)
            self._save_ui_bool("snow_theme_hint_shown", True)

        dlg = QDialog(self)
        dlg.setWindowTitle("VoidBox -- Quick Settings")
        dlg.setMinimumWidth(420)
        QTimer.singleShot(0, lambda: apply_windows_titlebar_theme(dlg))

        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)

        hdr = QLabel("Welcome to VoidBox -- Quick Settings" if first_run else "VoidBox Quick Settings")
        hdr.setFont(QFont("Segoe UI", 11, QFont.Bold))
        lay.addWidget(hdr)

        sub = QLabel("Customize your appearance and defaults. You can change any of these anytime in Settings.")
        sub.setObjectName("MutedLabel")
        sub.setWordWrap(True)
        lay.addWidget(sub)

        theme_row = QHBoxLayout()
        theme_row.addWidget(QLabel("Theme:"))
        cmb_theme = QComboBox()
        for tid, label in THEME_LABELS.items():
            cmb_theme.addItem(label, tid)
        cur_idx = cmb_theme.findData(get_active_theme())
        if cur_idx >= 0:
            cmb_theme.setCurrentIndex(cur_idx)
        cmb_theme.currentIndexChanged.connect(
            lambda _i: (
                self._on_theme_selected(str(cmb_theme.currentData() or "dark")),
                apply_windows_titlebar_theme(dlg, str(cmb_theme.currentData() or "dark")),
            )
        )
        theme_row.addWidget(cmb_theme, 1)
        lay.addLayout(theme_row)

        chk_snow = QCheckBox("Winter Snowfall (calm background snow, auto Nov 15 - Mar 15)")
        chk_snow.setChecked(self.act_winter_snowfall.isChecked())
        lay.addWidget(chk_snow)

        chk_wind = QCheckBox("Mouse Wind (subtle cursor breeze when brushing snow)")
        chk_wind.setChecked(self.act_mouse_wind.isChecked())
        chk_wind.setEnabled(chk_snow.isChecked())
        chk_snow.toggled.connect(chk_wind.setEnabled)
        lay.addWidget(chk_wind)

        chk_bh = QCheckBox("Enable RMB Black Hole (hold Right-Click to pull & sling snow)")
        chk_bh.setChecked(self.act_blackhole_snow.isChecked())
        chk_bh.setEnabled(chk_snow.isChecked())
        chk_snow.toggled.connect(chk_bh.setEnabled)
        lay.addWidget(chk_bh)

        chk_pro_tabs = QCheckBox("Show All Pro Tabs (Detections, Files & Reg, Memory, Diff & Sandbox)")
        chk_pro_tabs.setChecked(
            all(self.telemetry_tabs.isTabVisible(i) for i in range(4, self.telemetry_tabs.count()))
            if hasattr(self.telemetry_tabs, "isTabVisible")
            else False
        )
        lay.addWidget(chk_pro_tabs)

        chk_unlim = QCheckBox("Always Unlimited Session Timeout (stop manually instead of 120s cutoff)")
        chk_unlim.setChecked(self.act_always_unlimited.isChecked())
        lay.addWidget(chk_unlim)

        chk_updates = QCheckBox("Check for GitHub Release Updates on Startup (read-only)")
        chk_updates.setChecked(self.act_auto_update_check.isChecked())
        lay.addWidget(chk_updates)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        btn_ok = self._make_button("Get Started" if first_run else "Save && Close", "Apply quick settings", "primary")
        btn_ok.clicked.connect(dlg.accept)
        btn_row.addWidget(btn_ok)
        lay.addLayout(btn_row)

        if dlg.exec_() == QDialog.Accepted:
            self.act_winter_snowfall.setChecked(chk_snow.isChecked())
            self.act_mouse_wind.setChecked(chk_wind.isChecked())
            self.act_blackhole_snow.setChecked(chk_bh.isChecked())
            self._apply_tab_preset(pro=chk_pro_tabs.isChecked())
            self.act_always_unlimited.setChecked(chk_unlim.isChecked())
            self.act_auto_update_check.setChecked(chk_updates.isChecked())
        dlg.deleteLater()
        self.activateWindow()
        self.raise_()

    def _show_winter_theme_hint(self) -> None:
        if not self.act_winter_snowfall.isChecked():
            return
        if self._load_ui_bool("snow_theme_hint_shown", False):
            return
        self._save_ui_bool("snow_theme_hint_shown", True)
        try:
            bar = self.menuBar()
            rect = bar.actionGeometry(self._settings_menu_action)
            anchor_x = bar.x() + rect.center().x()
            anchor_y = bar.y() + bar.height() + 2
            self._blackhole_hint_bubble.show_hint(
                anchor_x,
                anchor_y,
                get_active_theme(),
                "Winter Snowfall is active -- you can disable it in Settings -> Themes -> Winter",
                duration_ms=6000,
            )
        except Exception:
            pass

    def resizeEvent(self, event: Any) -> None:  # noqa: N802
        super().resizeEvent(event)
        if hasattr(self, "snow_overlay") and self.snow_overlay is not None:
            self.snow_overlay.sync_to_parent()

    def _on_theme_selected(self, theme_id: str) -> None:
        app = QApplication.instance()
        if app is not None:
            qss = apply_theme(app, theme_id)
        else:
            qss = get_active_qss()
        save_theme_preference(theme_id)
        apply_windows_titlebar_theme(self, theme_id)
        if hasattr(self, "snow_overlay") and self.snow_overlay is not None:
            self.snow_overlay.set_light_theme(theme_id == "light")
        self.setStyleSheet(qss)
        self.verdict_banner.refresh_theme()
        if hasattr(self, "behavior_map"):
            self.behavior_map.refresh_theme()
        for tid, act in self._theme_actions.items():
            act.setChecked(tid == get_active_theme())
        try:
            self._rebuild_timeline_table()
        except Exception:
            pass
        if self.statusBar() is not None:
            self.statusBar().showMessage(f"Theme applied: {THEME_LABELS.get(get_active_theme(), theme_id)}", 4000)

    def _on_telemetry_tab_changed(self, index: int) -> None:
        if hasattr(self, "snow_overlay") and self.snow_overlay is not None:
            self.snow_overlay.refresh_ledges_now()
        if hasattr(self, "behavior_map") and self.telemetry_tabs.widget(index) is self.behavior_map:
            self._refresh_behavior_map(live=True)

    def _refresh_behavior_map(self, live: bool = False) -> None:
        if self._replay_mode and self._replayed_summary is not None:
            from voidbox.core.behavior_graph import build_behavior_graph

            data = build_behavior_graph(self._replayed_summary)
            if live:
                self.behavior_map.update_graph_live(data)
            else:
                self.behavior_map.load_graph(data)
            return
        if not hasattr(self.controller, "get_behavior_graph_data"):
            return
        data = self.controller.get_behavior_graph_data()
        if data is not None:
            if live:
                self.behavior_map.update_graph_live(data)
            else:
                self.behavior_map.load_graph(data)

    def _on_open_html_graph_clicked(self) -> None:
        if self._replay_mode and self._replayed_report_dir:
            cand = Path(self._replayed_report_dir) / "behavior_graph.html"
            if cand.is_file():
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(cand)))
                if self.statusBar() is not None:
                    self.statusBar().showMessage(f"Opened interactive graph: {cand}", 4000)
                return
        if not hasattr(self.controller, "ensure_behavior_graph_html"):
            return
        html_path = self.controller.ensure_behavior_graph_html()
        if html_path and Path(html_path).is_file():
            QDesktopServices.openUrl(QUrl.fromLocalFile(html_path))
            if self.statusBar() is not None:
                self.statusBar().showMessage(f"Opened interactive graph: {html_path}", 4000)
        else:
            QMessageBox.information(
                self,
                "No Session Graph Yet",
                "Run an analysis session first to generate behavior_graph.html.",
            )

    def _build_file_target_tab(self) -> QWidget:
        tab = QWidget()
        grid = QGridLayout(tab)
        grid.setContentsMargins(8, 8, 8, 6)
        grid.setHorizontalSpacing(6)
        grid.setVerticalSpacing(10)

        self.file_path_edit = QLineEdit()
        self.file_path_edit.setObjectName("MonospaceInput")
        self.file_path_edit.setPlaceholderText(".exe, .ps1, .bat, .cmd, .vbs, .js, .hta, .py, .msi")
        self.file_path_edit.setToolTip("Full path of the executable or script to analyze (or drag & drop a file anywhere)")
        self.file_path_edit.setClearButtonEnabled(True)
        self.file_path_edit.textChanged.connect(self._on_target_file_text_changed)
        self.browse_file_btn = self._make_button("Browse...", "Pick the target file")
        self.browse_file_btn.setProperty("compact", True)

        self.args_edit = QLineEdit()
        self.args_edit.setObjectName("MonospaceInput")
        self.args_edit.setPlaceholderText("Optional args")
        self.args_edit.setToolTip("Optional command-line arguments passed to the target")
        self.args_edit.setClearButtonEnabled(True)

        self.workdir_edit = QLineEdit()
        self.workdir_edit.setObjectName("MonospaceInput")
        self.workdir_edit.setPlaceholderText("Defaults to target folder")
        self.workdir_edit.setToolTip("Working directory for the target process")
        self.workdir_edit.setClearButtonEnabled(True)
        self.browse_workdir_btn = self._make_button("Browse...", "Pick the working directory")
        self.browse_workdir_btn.setProperty("compact", True)

        lbl_file = QLabel("File")
        lbl_file.setBuddy(self.file_path_edit)
        grid.addWidget(lbl_file, 0, 0)
        grid.addWidget(self.file_path_edit, 0, 1, 1, 3)
        grid.addWidget(self.browse_file_btn, 0, 4)

        lbl_args = QLabel("Args")
        lbl_args.setBuddy(self.args_edit)
        lbl_wd = QLabel("Work dir")
        lbl_wd.setBuddy(self.workdir_edit)
        grid.addWidget(lbl_args, 1, 0)
        grid.addWidget(self.args_edit, 1, 1)
        grid.addWidget(lbl_wd, 1, 2)
        grid.addWidget(self.workdir_edit, 1, 3)
        grid.addWidget(self.browse_workdir_btn, 1, 4)

        # Compact Drag & Drop + Instant SHA-256 preview bar
        drop_bar = QFrame()
        drop_bar.setObjectName("SubtleStrip")
        db_lay = QHBoxLayout(drop_bar)
        db_lay.setContentsMargins(8, 4, 6, 4)
        db_lay.setSpacing(8)
        self.target_info_label = QLabel(
            "Drag && drop any sample file onto VoidBox to load it (instant SHA-256 preview)"
        )
        self.target_info_label.setObjectName("MutedLabel")
        self.target_info_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.btn_copy_sha256 = self._make_button("Copy SHA-256", "Copy the target file's SHA-256 hash to clipboard")
        self.btn_copy_sha256.setProperty("compact", True)
        self.btn_copy_sha256.setVisible(False)
        self.btn_copy_sha256.clicked.connect(self._on_copy_target_sha256)
        db_lay.addWidget(self.target_info_label, 1)
        db_lay.addWidget(self.btn_copy_sha256)
        grid.addWidget(drop_bar, 2, 0, 1, 5)

        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 2)
        grid.setRowStretch(3, 1)
        return tab

    def _on_target_file_text_changed(self, text: str) -> None:
        raw = (text or "").strip().strip('"')
        p = Path(raw) if raw else None
        if p is None or not p.is_file():
            self._current_target_sha256 = ""
            self.btn_copy_sha256.setVisible(False)
            self.target_info_label.setText(
                "Drag && drop any sample file onto VoidBox to load it (instant SHA-256 preview)"
            )
            return
        try:
            import hashlib

            size_b = p.stat().st_size
            size_str = (
                f"{size_b / (1024 * 1024):.2f} MB"
                if size_b >= 1024 * 1024
                else (f"{size_b / 1024:.1f} KB" if size_b >= 1024 else f"{size_b} B")
            )
            if size_b <= 32 * 1024 * 1024:
                h = hashlib.sha256()
                with p.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        h.update(chunk)
                digest = h.hexdigest()
                self._current_target_sha256 = digest
                self.target_info_label.setText(f"SHA-256: {digest}  ({size_str})")
                self.btn_copy_sha256.setVisible(True)
            else:
                self._current_target_sha256 = ""
                self.btn_copy_sha256.setVisible(False)
                self.target_info_label.setText(f"Selected: {p.name} ({size_str} -- hash computed on launch)")
        except Exception:
            self._current_target_sha256 = ""
            self.btn_copy_sha256.setVisible(False)

    def _on_copy_target_sha256(self) -> None:
        if not self._current_target_sha256:
            return
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self._current_target_sha256)
        if self.statusBar() is not None:
            self.statusBar().showMessage(f"Copied SHA-256: {self._current_target_sha256[:16]}...", 4000)

    def dragEnterEvent(self, event: Any) -> None:  # noqa: N802
        mime = event.mimeData() if event is not None else None
        if mime is not None and mime.hasUrls():
            for url in mime.urls():
                if url.isLocalFile() and Path(url.toLocalFile()).is_file():
                    event.acceptProposedAction()
                    return
        super().dragEnterEvent(event)

    def dropEvent(self, event: Any) -> None:  # noqa: N802
        mime = event.mimeData() if event is not None else None
        if mime is not None and mime.hasUrls():
            for url in mime.urls():
                if url.isLocalFile():
                    local_path = url.toLocalFile()
                    if Path(local_path).is_file():
                        self.target_mode_tabs.setCurrentIndex(0)
                        self.file_path_edit.setText(local_path)
                        if self.statusBar() is not None:
                            self.statusBar().showMessage(f"Loaded target via Drag & Drop: {Path(local_path).name}", 4000)
                        event.acceptProposedAction()
                        return
        super().dropEvent(event)
    def _build_timeline_verdict_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        splitter = QSplitter(Qt.Horizontal)

        # Left: Live Telemetry Timeline
        left_widget = QWidget()
        left_layout = QVBoxLayout(left_widget)
        left_layout.setContentsMargins(0, 0, 4, 0)
        left_layout.setSpacing(8)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(6)
        cat_label = QLabel("Category")
        self.timeline_category_combo = QComboBox()
        self.timeline_category_combo.addItem("ALL", "ALL")
        for cat in EventCategory:
            self.timeline_category_combo.addItem(cat.value, cat.value)
        self._configure_combo(
            self.timeline_category_combo, "Filter live timeline events by telemetry category"
        )
        cat_label.setBuddy(self.timeline_category_combo)
        filter_row.addWidget(cat_label)
        filter_row.addWidget(self.timeline_category_combo)

        self.timeline_search_edit = QLineEdit()
        self.timeline_search_edit.setPlaceholderText(
            "Search PID, process, action, target, or summary..."
        )
        self.timeline_search_edit.setToolTip(
            "Filter timeline rows by substring across PID, process, action, target, or summary"
        )
        self.timeline_search_edit.setClearButtonEnabled(True)
        filter_row.addWidget(self.timeline_search_edit, 1)

        self.btn_clear_filters = self._make_button(
            "Clear", "Reset category filter and search text"
        )
        self.chk_autoscroll = QCheckBox("Auto-scroll")
        self.chk_autoscroll.setToolTip("Automatically scroll the timeline to the newest event")
        self.chk_autoscroll.setChecked(True)
        filter_row.addWidget(self.btn_clear_filters)
        filter_row.addWidget(self.chk_autoscroll)

        self.timeline_table = QTableWidget(0, 7)
        self.timeline_table.setHorizontalHeaderLabels(
            ["Time", "Severity", "Category", "PID", "Process", "Action", "Target / Summary"]
        )
        self._configure_readonly_table(self.timeline_table)
        hdr = self.timeline_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(6, QHeaderView.Stretch)

        left_layout.addLayout(filter_row)
        left_layout.addWidget(self.timeline_table, 1)

        # Right: Verdict Transitions + Triggered Heuristics
        right_splitter = QSplitter(Qt.Vertical)

        trans_group = QGroupBox("Live Verdict Transitions")
        trans_layout = self._group_layout(trans_group)
        self.transitions_table = QTableWidget(0, 6)
        self.transitions_table.setHorizontalHeaderLabels(
            ["Time", "From", "To", "Score", "Rule", "Reason"]
        )
        self._configure_readonly_table(self.transitions_table)
        t_hdr = self.transitions_table.horizontalHeader()
        t_hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        t_hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        t_hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        t_hdr.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        t_hdr.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        t_hdr.setSectionResizeMode(5, QHeaderView.Stretch)
        trans_layout.addWidget(self.transitions_table)

        hits_group = QGroupBox("Triggered Heuristic Rules")
        hits_layout = self._group_layout(hits_group)
        self.hits_table = QTableWidget(0, 6)
        self.hits_table.setHorizontalHeaderLabels(
            ["Rule ID", "MITRE", "Tier", "Delta", "Hits", "Title / Evidence"]
        )
        self._configure_readonly_table(self.hits_table)
        h_hdr = self.hits_table.horizontalHeader()
        h_hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        h_hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        h_hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        h_hdr.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        h_hdr.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        h_hdr.setSectionResizeMode(5, QHeaderView.Stretch)
        hits_layout.addWidget(self.hits_table)

        right_splitter.addWidget(trans_group)
        right_splitter.addWidget(hits_group)
        right_splitter.setSizes([200, 260])

        splitter.addWidget(left_widget)
        splitter.addWidget(right_splitter)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([760, 480])

        layout.addWidget(splitter, 1)
        return tab

    def _build_process_tree_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        splitter = QSplitter(Qt.Vertical)

        proc_group = QGroupBox("Observed Process Hierarchy")
        proc_layout = self._group_layout(proc_group)
        self.process_tree = QTreeWidget()
        self.process_tree.setHeaderLabels(["PID", "PPID", "Name", "Status", "Executable", "Command Line"])
        self.process_tree.setAlternatingRowColors(True)
        self.process_tree.setSelectionBehavior(QAbstractItemView.SelectRows)
        p_hdr = self.process_tree.header()
        p_hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        p_hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        p_hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        p_hdr.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        p_hdr.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        p_hdr.setSectionResizeMode(5, QHeaderView.Stretch)
        proc_layout.addWidget(self.process_tree)

        meta_group = QGroupBox("Target Metadata (Hashes Omitted)")
        meta_layout = self._group_layout(meta_group)
        self.metadata_view = QPlainTextEdit()
        self.metadata_view.setObjectName("MonospaceView")
        self.metadata_view.setReadOnly(True)
        self.metadata_view.setPlainText(_format_metadata_text(None))
        meta_layout.addWidget(self.metadata_view)

        splitter.addWidget(proc_group)
        splitter.addWidget(meta_group)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([340, 200])

        layout.addWidget(splitter, 1)
        return tab

    def _build_network_dns_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(6)

        net_bar = QHBoxLayout()
        net_bar.setSpacing(6)

        proto_lbl = QLabel("Proto")
        self.net_proto_combo = QComboBox()
        for p in ("ALL", "TCP", "UDP", "TLS", "HTTP", "DNS", "FAKE NET", "BLOCKED"):
            self.net_proto_combo.addItem(p, p)
        self._configure_combo(self.net_proto_combo, "Filter live network stream by protocol", min_chars=8)
        proto_lbl.setBuddy(self.net_proto_combo)

        self.net_search_edit = QLineEdit()
        self.net_search_edit.setPlaceholderText("Filter IP, domain, SNI, port, or process...")
        self.net_search_edit.setToolTip("Filter network traffic rows (Wireshark-style substring filter)")
        self.net_search_edit.setClearButtonEnabled(True)

        self.net_hint_label = QLabel("0 connections | 0 TLS/HTTP | 0 DNS")
        self.net_hint_label.setObjectName("MutedLabel")

        self.btn_block_ip = self._make_button(
            "Block IP",
            "Block traffic to/from the selected row's remote IP in Windows Firewall",
            "danger",
        )
        self.btn_block_ip.setProperty("compact", True)
        self.btn_unblock_ip = self._make_button(
            "Unblock IP",
            "Remove the firewall block rule for the selected row's remote IP",
        )
        self.btn_unblock_ip.setProperty("compact", True)
        self.btn_net_open_pcap = self._make_button(
            "Open PCAP",
            "Open the captured capture_lite.pcap file in Wireshark / default viewer",
        )
        self.btn_net_open_pcap.setProperty("compact", True)

        net_bar.addWidget(proto_lbl)
        net_bar.addWidget(self.net_proto_combo)
        net_bar.addWidget(self.net_search_edit, 1)
        net_bar.addWidget(self.net_hint_label)
        net_bar.addWidget(self.btn_block_ip)
        net_bar.addWidget(self.btn_unblock_ip)
        net_bar.addWidget(self.btn_net_open_pcap)
        layout.addLayout(net_bar)

        self.connections_table = QTableWidget(0, 8)
        self.connections_table.setHorizontalHeaderLabels(
            ["Time", "Proto", "PID / Process", "Source", "Destination", "Domain / SNI / Host", "State / Info", "Status"]
        )
        self._configure_readonly_table(self.connections_table)
        self.connections_table.setContextMenuPolicy(Qt.CustomContextMenu)
        c_hdr = self.connections_table.horizontalHeader()
        for idx in (0, 1, 2, 3, 4, 7):
            c_hdr.setSectionResizeMode(idx, QHeaderView.ResizeToContents)
        c_hdr.setSectionResizeMode(5, QHeaderView.Stretch)
        c_hdr.setSectionResizeMode(6, QHeaderView.Stretch)

        self._net_stack, self._net_empty_label = self._wrap_with_empty_state(
            self.connections_table,
            "No network activity captured yet.\n\n"
            "Possible reasons:\n"
            "- Target has not made any network requests yet\n"
            "- Outbound network blocking / lockdown is enabled\n"
            "- Target reused an already-running process outside the Job Object",
        )
        layout.addWidget(self._net_stack, 1)

        # Hidden compatibility table (all DNS queries are merged directly into the unified Wireshark stream above)
        self.dns_table = QTableWidget(0, 4)
        self.dns_table.setVisible(False)
        return tab

    def _build_yara_empty_text(self) -> str:
        n_rules = 0
        eng_name = "builtin"
        try:
            ye = getattr(self.controller, "yara_engine", None)
            if ye is not None:
                n_rules = int(getattr(ye, "rule_count", 0) or 0)
                eng_name = str(getattr(ye, "engine_name", "builtin") or "builtin")
        except Exception:
            pass
        return f"No YARA matches found.\n\nLoaded rules: {n_rules}  |  Engine: {eng_name}"

    def _build_detections_quarantine_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        bar = QHBoxLayout()
        bar.setSpacing(6)
        self.fakenet_tab_status = QLabel("FakeNet Decoy: Inactive (enable in Settings -> Protection Rules)")
        self.fakenet_tab_status.setObjectName("MutedLabel")
        self.btn_reload_yara = self._make_button(
            "Reload YARA", "Reload YARA signatures, community rules, and allowlist.json live"
        )
        self.btn_open_pcap = self._make_button(
            "Open PCAP", "Open the session capture_lite.pcap artifact in Wireshark / default viewer"
        )
        self.btn_vt_quarantine = self._make_button(
            "VT Scan Selected", "Scan the selected quarantined dropped file with VirusTotal"
        )
        self.btn_open_quarantine = self._make_button(
            "Open Quarantine", "Open the session quarantine folder (.quarantine files + infected ZIP)"
        )
        bar.addWidget(self.fakenet_tab_status, 1)
        bar.addWidget(self.btn_reload_yara)
        bar.addWidget(self.btn_open_pcap)
        bar.addWidget(self.btn_vt_quarantine)
        bar.addWidget(self.btn_open_quarantine)
        layout.addLayout(bar)

        splitter = QSplitter(Qt.Vertical)
        top_splitter = QSplitter(Qt.Horizontal)

        # 1. YARA Matches (top-left)
        yara_group = QGroupBox("YARA Signature Matches")
        yara_layout = self._group_layout(yara_group)
        self.yara_table = QTableWidget(0, 6)
        self.yara_table.setHorizontalHeaderLabels(
            ["Rule", "Severity", "Source", "MITRE", "Target", "Matched Strings"]
        )
        self._configure_readonly_table(self.yara_table)
        yh = self.yara_table.horizontalHeader()
        for col in (0, 1, 2, 3):
            yh.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        yh.setSectionResizeMode(4, QHeaderView.Stretch)
        yh.setSectionResizeMode(5, QHeaderView.Stretch)
        self._yara_stack, self._yara_empty_label = self._wrap_with_empty_state(
            self.yara_table,
            self._build_yara_empty_text(),
        )
        yara_layout.addWidget(self._yara_stack)

        # 2. Captured TLS SNI / HTTP Host + FakeNet Fooled C2 (top-right)
        sni_group = QGroupBox("Captured TLS SNI / HTTP Host && FakeNet Decoy Intercepts")
        sni_layout = self._group_layout(sni_group)
        self.sni_fakenet_table = QTableWidget(0, 4)
        self.sni_fakenet_table.setHorizontalHeaderLabels(
            ["Type", "Host / SNI", "Remote / Request Path", "Details / User-Agent"]
        )
        self._configure_readonly_table(self.sni_fakenet_table)
        sh = self.sni_fakenet_table.horizontalHeader()
        sh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        sh.setSectionResizeMode(1, QHeaderView.Stretch)
        sh.setSectionResizeMode(2, QHeaderView.Stretch)
        sh.setSectionResizeMode(3, QHeaderView.Stretch)
        self._sni_stack, self._sni_empty_label = self._wrap_with_empty_state(
            self.sni_fakenet_table,
            "No TLS SNI, HTTP Host, or FakeNet intercepts yet.",
        )
        sni_layout.addWidget(self._sni_stack)

        top_splitter.addWidget(yara_group)
        top_splitter.addWidget(sni_group)
        top_splitter.setSizes([580, 580])

        # 3. Quarantined Dropped Files (bottom full-width)
        q_group = QGroupBox("Quarantined Dropped Files (.quarantine + quarantine_infected.zip, pw: infected)")
        q_layout = self._group_layout(q_group)
        self.quarantine_table = QTableWidget(0, 5)
        self.quarantine_table.setHorizontalHeaderLabels(
            ["Quarantine File", "Size", "SHA-256 (prefix)", "Original Path", "Captured"]
        )
        self._configure_readonly_table(self.quarantine_table)
        qh = self.quarantine_table.horizontalHeader()
        for col in (0, 1, 2, 4):
            qh.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        qh.setSectionResizeMode(3, QHeaderView.Stretch)
        self._quarantine_stack, self._quarantine_empty_label = self._wrap_with_empty_state(
            self.quarantine_table,
            "No dropped executables or scripts quarantined yet.",
        )
        q_layout.addWidget(self._quarantine_stack)

        splitter.addWidget(top_splitter)
        splitter.addWidget(q_group)
        splitter.setSizes([240, 200])
        layout.addWidget(splitter, 1)
        return tab

    def _build_files_registry_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        splitter = QSplitter(Qt.Vertical)

        file_group = QGroupBox("File Watchdog Events")
        file_layout = self._group_layout(file_group)
        self.file_table = QTableWidget(0, 4)
        self.file_table.setHorizontalHeaderLabels(["Time", "Severity", "Action", "Path"])
        self._configure_readonly_table(self.file_table)
        f_hdr = self.file_table.horizontalHeader()
        f_hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        f_hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        f_hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        f_hdr.setSectionResizeMode(3, QHeaderView.Stretch)
        self._file_stack, _ = self._wrap_with_empty_state(
            self.file_table,
            "No filesystem watchdog events captured yet.",
        )
        file_layout.addWidget(self._file_stack)

        reg_group = QGroupBox("Registry Watcher Events")
        reg_layout = self._group_layout(reg_group)
        self.registry_table = QTableWidget(0, 4)
        self.registry_table.setHorizontalHeaderLabels(["Time", "Severity", "Action", "Key & Value"])
        self._configure_readonly_table(self.registry_table)
        r_hdr = self.registry_table.horizontalHeader()
        r_hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        r_hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        r_hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        r_hdr.setSectionResizeMode(3, QHeaderView.Stretch)
        self._reg_stack, _ = self._wrap_with_empty_state(
            self.registry_table,
            "No registry modifications captured yet.",
        )
        reg_layout.addWidget(self._reg_stack)

        splitter.addWidget(file_group)
        splitter.addWidget(reg_group)
        splitter.setSizes([260, 260])

        layout.addWidget(splitter, 1)
        return tab

    def _build_memory_evasion_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        action_bar = QHBoxLayout()
        action_bar.setSpacing(8)
        proc_filter_label = QLabel("Process")
        self.mem_process_combo = QComboBox()
        self.mem_process_combo.addItem("All Target Processes", None)
        self._configure_combo(
            self.mem_process_combo,
            "Filter extracted memory indicators by target process",
            min_chars=22,
        )
        proc_filter_label.setBuddy(self.mem_process_combo)
        action_bar.addWidget(proc_filter_label)
        action_bar.addWidget(self.mem_process_combo)

        self.btn_dump_memory = self._make_button(
            "Dump Memory",
            "Scan target process memory now and extract strings, URLs, IPs and payloads",
            "primary",
        )
        action_bar.addWidget(self.btn_dump_memory)

        self.mem_status_label = QLabel("No memory dumps captured yet.")
        self.mem_status_label.setObjectName("MutedLabel")
        action_bar.addWidget(self.mem_status_label, 1)

        layout.addLayout(action_bar)

        splitter = QSplitter(Qt.Vertical)

        ioc_group = QGroupBox("Categorized Memory IOCs")
        ioc_layout = self._group_layout(ioc_group)
        self.memory_ioc_tree = QTreeWidget()
        self.memory_ioc_tree.setHeaderLabels(["Category / Extracted Indicator", "PID / Process", "Notes"])
        self.memory_ioc_tree.setAlternatingRowColors(True)
        m_hdr = self.memory_ioc_tree.header()
        m_hdr.setSectionResizeMode(0, QHeaderView.Stretch)
        m_hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        m_hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self._mem_ioc_stack, self._mem_ioc_empty_label = self._wrap_with_empty_state(
            self.memory_ioc_tree,
            "No memory indicators extracted yet.\n\n"
            "Click 'Dump Memory' while a session is active to scan process memory for URLs, IPs, webhooks, and suspicious APIs.",
        )
        ioc_layout.addWidget(self._mem_ioc_stack)

        evasion_group = QGroupBox("Anti-VM Evasion && ETW / Sysmon / PowerShell 4104 Feed")
        evasion_layout = self._group_layout(evasion_group)
        self.evasion_feed_table = QTableWidget(0, 6)
        self.evasion_feed_table.setHorizontalHeaderLabels(
            ["Time", "Category", "Severity", "PID / Process", "Action", "Details"]
        )
        self._configure_readonly_table(self.evasion_feed_table)
        e_hdr = self.evasion_feed_table.horizontalHeader()
        e_hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        e_hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        e_hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        e_hdr.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        e_hdr.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        e_hdr.setSectionResizeMode(5, QHeaderView.Stretch)
        self._evasion_stack, _ = self._wrap_with_empty_state(
            self.evasion_feed_table,
            "No anti-VM evasion, PowerShell 4104, or ETW alerts captured yet.",
        )
        evasion_layout.addWidget(self._evasion_stack)

        splitter.addWidget(ioc_group)
        splitter.addWidget(evasion_group)
        splitter.setSizes([280, 220])

        layout.addWidget(splitter, 1)
        return tab

    def _build_diff_sandbox_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        splitter = QSplitter(Qt.Horizontal)

        diff_group = QGroupBox("Before / After System Diff")
        diff_layout = self._group_layout(diff_group)
        self.diff_tree = QTreeWidget()
        self.diff_tree.setHeaderLabels(["Diff Category / Artifact", "Summary"])
        self.diff_tree.setAlternatingRowColors(True)
        d_hdr = self.diff_tree.header()
        d_hdr.setSectionResizeMode(0, QHeaderView.Stretch)
        d_hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self._render_system_diff(None)
        diff_layout.addWidget(self.diff_tree)

        sandbox_group = QGroupBox("Host Windows Sandbox Generator")
        sandbox_layout = self._group_layout(sandbox_group)
        self.wsb_widget = WsbSetupWidget()
        sandbox_layout.addWidget(self.wsb_widget)

        splitter.addWidget(diff_group)
        splitter.addWidget(sandbox_group)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([600, 620])

        layout.addWidget(splitter, 1)
        return tab

    @staticmethod
    def _configure_readonly_table(table: QTableWidget) -> None:
        table.setAlternatingRowColors(True)
        table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setSelectionMode(QAbstractItemView.SingleSelection)
        table.verticalHeader().setVisible(False)
        fm = QFontMetrics(table.font())
        row_h = max(26, fm.height() + 12)
        table.verticalHeader().setDefaultSectionSize(row_h)
        table.verticalHeader().setMinimumSectionSize(row_h)
        hdr = table.horizontalHeader()
        if hdr is not None:
            hdr.setMinimumSectionSize(max(44, fm.averageCharWidth() * 6))
            hdr.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)

    def _refresh_dpi_table_metrics(self) -> None:
        """Recalculate row heights and minimum header widths cleanly on font/DPI changes."""
        for tbl in self.findChildren(QTableWidget):
            fm = QFontMetrics(tbl.font())
            row_h = max(26, fm.height() + 12)
            tbl.verticalHeader().setDefaultSectionSize(row_h)
            tbl.verticalHeader().setMinimumSectionSize(row_h)
            hdr = tbl.horizontalHeader()
            if hdr is not None:
                hdr.setMinimumSectionSize(max(44, fm.averageCharWidth() * 6))

    def changeEvent(self, event: Any) -> None:  # noqa: N802
        super().changeEvent(event)
        if event is not None and event.type() in (QEvent.FontChange, QEvent.StyleChange):
            try:
                self._refresh_dpi_table_metrics()
            except Exception:
                pass

    def _connect_signals(self) -> None:
        self.browse_file_btn.clicked.connect(self._on_browse_file)
        self.browse_workdir_btn.clicked.connect(self._on_browse_workdir)

        self.btn_start.clicked.connect(self._on_start_clicked)
        self.btn_freeze.clicked.connect(self._on_freeze_clicked)
        self.btn_resume.clicked.connect(self._on_resume_clicked)
        self.btn_force_kill.clicked.connect(self._on_force_kill_clicked)
        self.btn_stop_export.clicked.connect(self._on_stop_clicked)
        self.btn_save_report.clicked.connect(self._on_save_report_clicked)
        self.btn_open_logs.clicked.connect(self._on_open_logs_clicked)
        self.btn_rules.clicked.connect(self._on_rules_clicked)
        self.btn_blacklist.clicked.connect(self._on_blacklist_clicked)
        self.btn_copy_ai_prompt.clicked.connect(self._on_copy_ai_prompt_clicked)
        self.btn_vt_scan.clicked.connect(self._on_vt_scan_clicked)
        self.btn_vt_web.clicked.connect(self._on_vt_web_clicked)

        self.timeline_category_combo.currentIndexChanged.connect(self._rebuild_timeline_table)
        self.timeline_search_edit.textChanged.connect(self._rebuild_timeline_table)
        self.btn_clear_filters.clicked.connect(self._on_clear_filters)

        self.btn_block_ip.clicked.connect(self._on_block_selected_ip)
        self.btn_unblock_ip.clicked.connect(self._on_unblock_selected_ip)
        self.btn_net_open_pcap.clicked.connect(self._on_open_pcap_clicked)
        self.net_proto_combo.currentIndexChanged.connect(self._rebuild_network_stream_from_cache)
        self.net_search_edit.textChanged.connect(self._rebuild_network_stream_from_cache)
        self.connections_table.customContextMenuRequested.connect(self._on_conn_context_menu)

        self.btn_dump_memory.clicked.connect(self._on_dump_memory_clicked)
        self.mem_process_combo.currentIndexChanged.connect(self._on_mem_filter_changed)

        self.btn_reload_yara.clicked.connect(self._on_reload_yara_clicked)
        self.btn_open_pcap.clicked.connect(self._on_open_pcap_clicked)
        self.btn_vt_quarantine.clicked.connect(self._on_vt_quarantine_clicked)
        self.btn_open_quarantine.clicked.connect(self._on_open_quarantine_clicked)
        self.quarantine_table.cellDoubleClicked.connect(lambda _r, _c: self._on_vt_quarantine_clicked())

        for ext_btn, ext_secs in self.extend_timeout_buttons:
            ext_btn.clicked.connect(lambda _checked=False, s=ext_secs: self._on_extend_timeout_clicked(s))

    def _update_control_buttons(self, running: bool, frozen: bool, has_timeout: bool = False) -> None:
        stopping = bool(self._stop_in_progress)
        state = (bool(running), bool(frozen), bool(has_timeout), stopping)
        if self._last_running_state == state:
            return
        self._last_running_state = state

        self.btn_start.setEnabled(not running and not stopping)
        self.btn_freeze.setEnabled(running and not frozen and not stopping)
        self.btn_resume.setEnabled(running and frozen and not stopping)
        self.btn_force_kill.setEnabled(running and not stopping)
        self.btn_stop_export.setEnabled(running and not stopping)
        self.timeout_combo.setEnabled(not running and not stopping)
        can_extend = running and has_timeout and not stopping
        for ext_btn, _ in self.extend_timeout_buttons:
            ext_btn.setEnabled(can_extend)

    def _on_browse_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Target Executable or Script",
            self.file_path_edit.text().strip() or "",
            "Executables & Scripts (*.exe *.ps1 *.bat *.cmd *.vbs *.js *.hta *.py *.msi);;All Files (*)",
        )
        if path:
            norm = os.path.normpath(path)
            self.file_path_edit.setText(norm)
            if not self.workdir_edit.text().strip():
                self.workdir_edit.setText(str(Path(norm).parent))

    def _on_browse_workdir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self,
            "Select Working Directory",
            self.workdir_edit.text().strip() or "",
        )
        if chosen:
            self.workdir_edit.setText(os.path.normpath(chosen))

    def _build_target_config(self) -> Optional[TargetConfig]:
        timeout_seconds = int(self.timeout_combo.currentData() or 0)
        tamper_action = self.tamper_action_combo.currentData()
        if not isinstance(tamper_action, TamperAction):
            tamper_action = TamperAction.FREEZE_DUMP_KILL

        if self.target_mode_tabs.currentIndex() == 0:
            file_path = self.file_path_edit.text().strip()
            if not file_path:
                QMessageBox.warning(
                    self,
                    "Missing Target File",
                    "Please enter or browse to an executable or script file before starting analysis.",
                )
                return None
            return TargetConfig(
                mode=TargetMode.FILE,
                file_path=file_path,
                arguments=self.args_edit.text().strip(),
                working_dir=self.workdir_edit.text().strip(),
                timeout_seconds=timeout_seconds,
                block_outbound_on_start=self.chk_block_outbound.isChecked(),
                strict_sandbox_net_lockdown=self.chk_strict_lockdown.isChecked(),
                self_protect_enabled=self.chk_self_protect.isChecked(),
                tamper_action=tamper_action,
                zip_bomb_guard_enabled=self.act_zip_bomb_guard.isChecked(),
                auto_kill_on_ransomware=self.act_autokill_ransomware.isChecked(),
                auto_kill_on_malicious=self.act_autokill_malicious.isChecked(),
                quarantine_dropped_files=self.act_quarantine_dropped.isChecked(),
                fake_net_enabled=self.act_fake_net.isChecked(),
                sandbox_cloak_enabled=self.act_sandbox_cloak.isChecked(),
            )

        winr_cmd = self.winr_panel.get_command().strip()
        if not winr_cmd:
            QMessageBox.warning(
                self,
                "Missing Win+R Command",
                "Please paste a Win+R command to analyze before starting.",
            )
            return None
        return TargetConfig(
            mode=TargetMode.WIN_R,
            winr_command=winr_cmd,
            timeout_seconds=timeout_seconds,
            block_outbound_on_start=self.chk_block_outbound.isChecked(),
            strict_sandbox_net_lockdown=self.chk_strict_lockdown.isChecked(),
            self_protect_enabled=self.chk_self_protect.isChecked(),
            tamper_action=tamper_action,
            zip_bomb_guard_enabled=self.act_zip_bomb_guard.isChecked(),
            auto_kill_on_ransomware=self.act_autokill_ransomware.isChecked(),
            auto_kill_on_malicious=self.act_autokill_malicious.isChecked(),
            quarantine_dropped_files=self.act_quarantine_dropped.isChecked(),
            fake_net_enabled=self.act_fake_net.isChecked(),
            sandbox_cloak_enabled=self.act_sandbox_cloak.isChecked(),
        )

    def _clear_session_views(self) -> None:
        self._all_events.clear()
        self._manual_dumps_cache.clear()
        self._latest_processes.clear()
        self._last_transitions_count = -1
        self._last_hits_sig = None
        self._last_procs_sig = None
        self._last_metadata_sig = None
        self._last_conns_sig = None
        self._last_dns_sig = None
        self._last_dumps_sig = None
        self._last_diff_sig = None
        self._last_yara_sig = None
        self._last_sni_fake_sig = None
        self._last_quarantine_sig = None
        self._current_pcap_path = ""
        self._current_quarantine_dir = ""
        self._replayed_summary = None
        self._replayed_report_dir = ""

        self._net_cache = ([], [], [], [])
        self.timeline_table.setRowCount(0)
        self.transitions_table.setRowCount(0)
        self.hits_table.setRowCount(0)
        self.process_tree.clear()
        self.metadata_view.setPlainText(_format_metadata_text(None))
        self.connections_table.setRowCount(0)
        self._net_stack.setCurrentIndex(0)
        self.net_hint_label.setText("0 connections | 0 TLS/HTTP | 0 DNS")
        self.dns_table.setRowCount(0)
        self.yara_table.setRowCount(0)
        self._yara_empty_label.setText(self._build_yara_empty_text())
        self._yara_stack.setCurrentIndex(0)
        self.sni_fakenet_table.setRowCount(0)
        self._sni_stack.setCurrentIndex(0)
        self.quarantine_table.setRowCount(0)
        self._quarantine_stack.setCurrentIndex(0)
        self.fakenet_tab_status.setText("FakeNet Decoy: Inactive (enable in Settings -> Protection Rules)")
        self.fakenet_tab_status.setStyleSheet("")
        self.file_table.setRowCount(0)
        self._file_stack.setCurrentIndex(0)
        self.registry_table.setRowCount(0)
        self._reg_stack.setCurrentIndex(0)
        self.memory_ioc_tree.clear()
        self._mem_ioc_stack.setCurrentIndex(0)
        self.evasion_feed_table.setRowCount(0)
        self._evasion_stack.setCurrentIndex(0)
        self.mem_status_label.setText("No memory dumps captured yet.")
        self.kill_switch_alert.setVisible(False)
        self.kill_switch_alert.setText("")
        self._render_system_diff(None)

    def _on_start_clicked(self) -> None:
        config = self._build_target_config()
        if config is None:
            return

        if config.mode == TargetMode.FILE and config.zip_bomb_guard_enabled and config.file_path.strip():
            from voidbox.core.zip_guard import inspect_zip_bomb

            zb = inspect_zip_bomb(config.file_path.strip())
            if zb is not None:
                box = QMessageBox(self)
                box.setWindowTitle("Possible Zip Bomb Detected")
                box.setIcon(QMessageBox.Warning)
                box.setText(
                    f"Possible zip bomb detected in '{zb['filename']}'.\n"
                    "Do NOT launch this on your main host PC -- analyze it only inside Windows Sandbox."
                )
                box.setInformativeText(
                    f"Details: {zb['summary']}\n"
                    f"Archive size: {zb['archive_size_bytes']:,} bytes | "
                    f"Declared unpacked: {zb['uncompressed_bytes']:,} bytes | "
                    f"Entries: {zb['entry_count']:,} | Ratio: {zb['compression_ratio']}:1"
                )
                cancel_btn = box.addButton("Cancel (Recommended)", QMessageBox.RejectRole)
                run_btn = box.addButton("Run Anyway", QMessageBox.DestructiveRole)
                box.setDefaultButton(cancel_btn)
                box.exec_()
                if box.clickedButton() is not run_btn:
                    if self.statusBar() is not None:
                        self.statusBar().showMessage("Launch cancelled by Zip-Bomb Guard.", 5000)
                    return

        if config.mode == TargetMode.WIN_R:
            self.winr_panel.analyze_command()

        self._replay_mode = False
        self._clear_session_views()
        try:
            ok, msg = self.controller.start_session(config)
        except Exception as exc:
            QMessageBox.critical(self, "Launch Error", f"Failed to start analysis session:\n{exc}")
            return

        if not ok:
            self.statusBar().showMessage(f"Launch failed: {msg}")
            QMessageBox.warning(self, "Launch Failed", msg or "Could not start analysis session.")
            return

        self.statusBar().showMessage(msg or "Analysis session started.")
        self._on_poll_tick()

    def _on_extend_timeout_clicked(self, delta_seconds: int) -> None:
        try:
            ok, msg = self.controller.extend_timeout(delta_seconds)
        except Exception as exc:
            self.statusBar().showMessage(f"Extend timeout error: {exc}")
            return
        self.statusBar().showMessage(msg or (f"Extended timeout by +{delta_seconds}s." if ok else "Could not extend timeout."))
        self._on_poll_tick()

    def _on_freeze_clicked(self) -> None:
        try:
            ok, msg = self.controller.freeze_target()
        except Exception as exc:
            self.statusBar().showMessage(f"Freeze error: {exc}")
            return
        self.statusBar().showMessage(msg or ("Target frozen." if ok else "Freeze failed."))
        if not ok:
            QMessageBox.warning(self, "Freeze Failed", msg or "Could not freeze target.")
        self._on_poll_tick()

    def _on_resume_clicked(self) -> None:
        try:
            ok, msg = self.controller.resume_target()
        except Exception as exc:
            self.statusBar().showMessage(f"Resume error: {exc}")
            return
        self.statusBar().showMessage(msg or ("Target resumed." if ok else "Resume failed."))
        if not ok:
            QMessageBox.warning(self, "Resume Failed", msg or "Could not resume target.")
        self._on_poll_tick()

    def _on_force_kill_clicked(self) -> None:
        try:
            ok, msg = self.controller.force_kill_target()
        except Exception as exc:
            self.statusBar().showMessage(f"Force kill error: {exc}")
            return
        self.statusBar().showMessage(msg or ("Target killed." if ok else "Force kill failed."))
        if not ok:
            QMessageBox.warning(self, "Force Kill Failed", msg or "Could not force kill target.")
        self._on_poll_tick()

    def _on_stop_clicked(self) -> None:
        if self._stop_in_progress:
            return
        self._stop_in_progress = True
        self._last_running_state = None
        self.btn_start.setEnabled(False)
        self.btn_stop_export.setEnabled(False)
        self.btn_freeze.setEnabled(False)
        self.btn_resume.setEnabled(False)
        self.btn_force_kill.setEnabled(False)
        self.statusBar().showMessage("Stopping session, capturing diff, and exporting reports...")

        def _worker() -> None:
            try:
                summary = self.controller.stop_session()
                self._safe_emit(self._stop_done, summary, "")
            except Exception as exc:
                self._safe_emit(self._stop_done, None, str(exc))

        threading.Thread(target=_worker, name="VoidBox-StopSession", daemon=True).start()

    def _on_stop_finished(self, summary: Any, error_msg: str) -> None:
        self._stop_in_progress = False
        self._last_running_state = None
        if error_msg:
            QMessageBox.warning(self, "Stop Session Error", f"Error while stopping session:\n{error_msg}")
            self._on_poll_tick()
            return
        self._on_poll_tick()
        exported = getattr(summary, "export_paths", None) or []
        if exported:
            self.statusBar().showMessage(f"Session stopped. Exported {len(exported)} report file(s): {exported[0]}")
        else:
            self.statusBar().showMessage("Session stopped and finalized.")

    def _on_save_report_clicked(self) -> None:
        try:
            paths = self.controller.save_report_now() or []
        except Exception as exc:
            QMessageBox.warning(self, "Save Report Error", f"Failed to save report:\n{exc}")
            return

        if paths:
            self.statusBar().showMessage(f"Saved {len(paths)} report file(s): {paths[0]}")
            QMessageBox.information(
                self,
                "Reports Saved",
                "Saved VoidBox report files:\n\n" + "\n".join(str(p) for p in paths),
            )
        else:
            self.statusBar().showMessage("No active or completed session data available to export yet.")

    def _on_open_logs_clicked(self) -> None:
        self._set_open_logs_highlight(False)
        if self._replay_mode and self._replayed_report_dir and Path(self._replayed_report_dir).is_dir():
            QDesktopServices.openUrl(QUrl.fromLocalFile(self._replayed_report_dir))
            self.statusBar().showMessage(f"Opened report folder: {self._replayed_report_dir}")
            return
        dirs: list[str] = []
        try:
            dirs = list(self.controller.get_report_dirs() or [])
        except Exception:
            dirs = []

        target_dir: Optional[Path] = None
        for d in dirs:
            if not d:
                continue
            p = Path(d)
            if p.exists() and p.is_dir():
                target_dir = p
                break
        if target_dir is None and dirs:
            try:
                p = Path(dirs[0])
                p.mkdir(parents=True, exist_ok=True)
                target_dir = p
            except Exception:
                target_dir = None
        if target_dir is None:
            target_dir = get_writable_data_dir()

        opened = QDesktopServices.openUrl(QUrl.fromLocalFile(str(target_dir)))
        if not opened and hasattr(os, "startfile"):
            try:
                os.startfile(str(target_dir))  # type: ignore[attr-defined]
                opened = True
            except Exception:
                opened = False
        self.statusBar().showMessage(
            f"Opened logs folder: {target_dir}" if opened else f"Logs folder path: {target_dir}"
        )

    def _on_rules_clicked(self) -> None:
        try:
            rules = self.controller.get_rules_catalog() or []
        except Exception as exc:
            QMessageBox.warning(self, "Rules Error", f"Failed to load rules catalog:\n{exc}")
            return
        dlg = RulesReferenceDialog(rules, self)
        dlg.exec_()

    def _on_blacklist_clicked(self) -> None:
        dlg = BlacklistDialog(self.controller, self)
        dlg.exec_()
        self._on_poll_tick()

    def _on_clear_filters(self) -> None:
        self.timeline_category_combo.setCurrentIndex(0)
        self.timeline_search_edit.clear()

    def _selected_connection_ip(self) -> tuple[str, str]:
        row = self.connections_table.currentRow()
        if row < 0:
            return "", ""
        first_item = self.connections_table.item(row, 0)
        ip = str(first_item.data(Qt.UserRole) or "").strip() if first_item is not None else ""
        if not ip:
            dest_item = self.connections_table.item(row, 4)
            raw_dest = dest_item.text().strip() if dest_item is not None else ""
            if ":" in raw_dest and not raw_dest.startswith("["):
                ip = raw_dest.rsplit(":", 1)[0].strip()
            else:
                ip = raw_dest
        proc_item = self.connections_table.item(row, 2)
        ctx = proc_item.text().strip() if proc_item is not None else ""
        return ip, ctx

    def _on_block_selected_ip(self) -> None:
        ip, ctx = self._selected_connection_ip()
        if not ip or ip in ("0.0.0.0", "::", "*"):
            self.statusBar().showMessage("Select a valid remote IP connection row to block.")
            return
        reason = f"Manual GUI block from {ctx}" if ctx else "Manual GUI block"
        try:
            ok, msg = self.controller.block_ip(ip, reason=reason)
        except Exception as exc:
            self.statusBar().showMessage(f"Block IP error: {exc}")
            return
        self.statusBar().showMessage(msg or (f"Blocked {ip}" if ok else f"Failed to block {ip}"))
        if not ok:
            QMessageBox.warning(self, "Block IP Failed", msg or f"Could not block {ip}.")
        self._last_conns_sig = None
        self._on_poll_tick()

    def _on_unblock_selected_ip(self) -> None:
        ip, _ = self._selected_connection_ip()
        if not ip:
            self.statusBar().showMessage("Select a connection row to unblock its remote IP.")
            return
        try:
            ok, msg = self.controller.unblock_ip(ip)
        except Exception as exc:
            self.statusBar().showMessage(f"Unblock IP error: {exc}")
            return
        self.statusBar().showMessage(msg or (f"Unblocked {ip}" if ok else f"Failed to unblock {ip}"))
        if not ok:
            QMessageBox.warning(self, "Unblock IP Failed", msg or f"Could not unblock {ip}.")
        self._last_conns_sig = None
        self._on_poll_tick()

    def _on_conn_context_menu(self, pos: Any) -> None:
        item = self.connections_table.itemAt(pos)
        if item is not None:
            self.connections_table.selectRow(item.row())
        ip, _ = self._selected_connection_ip()
        if not ip:
            return
        menu = QMenu(self)
        act_block = menu.addAction(f"Block Selected IP ({ip})")
        act_unblock = menu.addAction(f"Unblock IP ({ip})")
        act_copy = menu.addAction(f"Copy Remote IP ({ip})")
        chosen = menu.exec_(self.connections_table.viewport().mapToGlobal(pos))
        if chosen == act_block:
            self._on_block_selected_ip()
        elif chosen == act_unblock:
            self._on_unblock_selected_ip()
        elif chosen == act_copy:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(ip)
            self.statusBar().showMessage(f"Copied remote IP to clipboard: {ip}")

    def _on_dump_memory_clicked(self) -> None:
        if self._dump_in_progress:
            return
        if self._replay_mode:
            QMessageBox.information(
                self,
                "Loaded Report Mode",
                "Memory scanning is only available during an active analysis session.",
            )
            return
        self._dump_in_progress = True
        self.btn_dump_memory.setEnabled(False)
        self.statusBar().showMessage("Scanning target process memory...")

        def _worker() -> None:
            try:
                results = list(self.controller.dump_memory_now() or [])
                self._safe_emit(self._dump_done, results, "")
            except Exception as exc:
                self._safe_emit(self._dump_done, [], str(exc))

        threading.Thread(target=_worker, name="VoidBox-MemDump", daemon=True).start()

    def _on_dump_finished(self, results: list[Any], error_msg: str) -> None:
        self._dump_in_progress = False
        self.btn_dump_memory.setEnabled(True)
        if error_msg:
            QMessageBox.warning(self, "Memory Dump Error", f"Failed to dump memory:\n{error_msg}")
            return
        self._manual_dumps_cache = list(results)
        self._last_dumps_sig = None
        self._render_memory_dumps(self._manual_dumps_cache)
        self.statusBar().showMessage(f"Completed memory scan across {len(results)} process(es).")
        self._on_poll_tick()

    def _on_mem_filter_changed(self) -> None:
        self._last_dumps_sig = None
        if self._replay_mode and self._replayed_summary is not None:
            self._render_memory_dumps(list(getattr(self._replayed_summary, "memory_dumps", []) or []))
            return
        self._on_poll_tick()

    # --- Event Drain & Snapshot Refresh ---

    def _on_poll_tick(self) -> None:
        if self._replay_mode:
            return
        new_events: list[TelemetryEvent] = []
        event_bus = getattr(self.controller, "event_bus", None)
        if event_bus is not None:
            try:
                new_events = event_bus.drain_gui_queue(200) or []
            except Exception:
                new_events = []

        if new_events:
            self._ingest_events(new_events)

        try:
            snapshot = self.controller.get_session_snapshot() or {}
        except Exception:
            return

        session_id = str(snapshot.get("session_id") or "")
        if session_id and session_id != self._last_session_id:
            self._last_session_id = session_id
            self.session_status_label.setText(f"Session: {session_id}")

        running = bool(snapshot.get("running", False))
        frozen = bool(snapshot.get("frozen", False))
        remaining_s = snapshot.get("remaining_s", None)
        self._update_control_buttons(running=running, frozen=frozen, has_timeout=(remaining_s is not None))

        if running and not self._was_running_poll:
            self._set_open_logs_highlight(False)
            self._map_poll_ticks = 0
        elif not running and self._was_running_poll:
            self._set_open_logs_highlight(True)
            self._refresh_behavior_map(live=True)
        self._was_running_poll = running

        if running:
            self._map_poll_ticks += 1
            if self._map_poll_ticks % 10 == 0 and self.telemetry_tabs.currentWidget() is self.behavior_map:
                self._refresh_behavior_map(live=True)

        verdict = _coerce_verdict(snapshot.get("verdict", VerdictStatus.IDLE))
        score = int(snapshot.get("score", 0) or 0)
        reason = str(snapshot.get("verdict_reason") or "")
        elapsed_ms = float(snapshot.get("elapsed_ms", 0.0) or 0.0)
        is_admin = bool(snapshot.get("is_admin", False))
        is_sandbox = bool(snapshot.get("is_sandbox", False))

        fake_net_active = bool(snapshot.get("fake_net_active", False))
        fake_net_fooled = int(snapshot.get("fake_net_fooled_count", 0) or 0)
        fake_net_url = str(snapshot.get("fake_net_url") or "")
        self._current_pcap_path = str(snapshot.get("pcap_path") or "")
        self._current_quarantine_dir = str(snapshot.get("quarantine_dir") or "")

        transitions: list[VerdictTransition] = snapshot.get("transitions") or []
        self._sync_transitions_table(transitions)

        hits: list[HeuristicHit] = snapshot.get("hits") or []
        self._sync_hits_table(hits)

        processes: list[ProcessInfo] = snapshot.get("processes") or []
        self._sync_process_tree(processes)

        metadata: Optional[TargetMetadata] = snapshot.get("metadata")
        self._sync_metadata(metadata)

        connections: list[NetworkConnInfo] = snapshot.get("connections") or []
        dns_queries: list[DnsQueryInfo] = snapshot.get("dns_queries") or []
        tls_sni = list(snapshot.get("tls_sni_records") or [])
        fake_net_reqs = list(snapshot.get("fake_net_requests") or [])
        self._sync_network_stream(connections, dns_queries, tls_sni, fake_net_reqs)
        self._sync_dns_table(dns_queries)

        memory_dumps: list[MemoryDumpResult] = snapshot.get("memory_dumps") or self._manual_dumps_cache
        self._sync_memory_dumps(memory_dumps)

        system_diff: Optional[SystemDiff] = snapshot.get("system_diff")
        self._sync_system_diff(system_diff)

        yara_matches = list(snapshot.get("yara_matches") or [])
        self._sync_yara_table(yara_matches)

        self._sync_sni_fakenet_table(tls_sni, fake_net_reqs, fake_net_active, fake_net_url)

        quarantined_files = list(snapshot.get("quarantined_files") or [])
        self._sync_quarantine_table(quarantined_files)

        h_cnt = sum(1 for h in hits if h.score_delta > 0)
        net_cnt = len(connections) + len(tls_sni) + len(dns_queries) + len(fake_net_reqs)
        ev_summary = ""
        if running or verdict != VerdictStatus.IDLE or h_cnt or yara_matches or quarantined_files or net_cnt:
            ev_summary = f"{h_cnt} heuristic(s) | {len(yara_matches)} YARA | {len(quarantined_files)} dropped | {net_cnt} net"

        self.verdict_banner.update_state(
            verdict=verdict,
            score=score,
            reason=reason,
            elapsed_ms=elapsed_ms,
            remaining_s=remaining_s,
            is_admin=is_admin,
            is_sandbox=is_sandbox,
            frozen=frozen,
            fake_net_active=fake_net_active,
            fake_net_fooled=fake_net_fooled,
            evidence_summary=ev_summary,
        )

        ks: Optional[KillSwitchRecord] = snapshot.get("kill_switch")
        if ks is not None and getattr(ks, "triggered", False):
            pid_txt = f"PID {ks.offending_pid}" if ks.offending_pid is not None else "unknown PID"
            self.kill_switch_alert.setText(
                f"[SELF-PROTECT KILL-SWITCH TRIGGERED] {ks.reason} | Action: {ks.action_taken} | Offending: {pid_txt}"
            )
            self.kill_switch_alert.setVisible(True)
        elif self.kill_switch_alert.isVisible():
            self.kill_switch_alert.setVisible(False)

    def _ingest_events(self, events: list[TelemetryEvent]) -> None:
        self._all_events.extend(events)
        trimmed = False
        if len(self._all_events) > _MAX_GUI_EVENTS:
            overflow = len(self._all_events) - _MAX_GUI_EVENTS
            del self._all_events[:overflow]
            trimmed = True

        if trimmed:
            self._rebuild_timeline_table()
        else:
            self._append_matching_timeline_rows(events)

        for ev in events:
            cat = _coerce_category(ev.category)
            if cat == EventCategory.FILE:
                self._append_file_event(ev)
            elif cat == EventCategory.REGISTRY:
                self._append_registry_event(ev)
            elif cat in (EventCategory.EVASION, EventCategory.ETW, EventCategory.SELF_PROTECT, EventCategory.MEMORY):
                self._append_evasion_event(ev)

    def _event_matches_filter(self, ev: TelemetryEvent) -> bool:
        selected_cat = self.timeline_category_combo.currentData() or "ALL"
        cat_val = _coerce_category(ev.category).value
        if selected_cat != "ALL" and cat_val != selected_cat:
            return False

        needle = self.timeline_search_edit.text().strip().lower()
        if not needle:
            return True
        haystack = " ".join(
            [
                str(ev.pid or ""),
                ev.process_name or "",
                ev.action or "",
                ev.target or "",
                ev.summary or "",
                cat_val,
                _coerce_severity(ev.severity).value,
            ]
        ).lower()
        return needle in haystack

    def _append_timeline_row(self, ev: TelemetryEvent) -> None:
        sev = _coerce_severity(ev.severity)
        cat = _coerce_category(ev.category)
        fg_hex, bg_hex = SEVERITY_COLORS.get(sev, ("#e5e7eb", "#0d131f"))

        row = self.timeline_table.rowCount()
        self.timeline_table.insertRow(row)

        target_summary = ev.summary or ev.target
        if ev.target and ev.summary and ev.target not in ev.summary:
            target_summary = f"{ev.target} | {ev.summary}"

        values = [
            format_elapsed_ms(ev.elapsed_ms),
            sev.value,
            cat.value,
            str(ev.pid) if ev.pid is not None else "-",
            ev.process_name or "-",
            ev.action or "-",
            target_summary,
        ]
        fg_color = QColor(fg_hex)
        bg_color = QColor(bg_hex)
        for col, text in enumerate(values):
            item = QTableWidgetItem(text)
            item.setForeground(fg_color)
            if sev in (Severity.HIGH, Severity.CRITICAL, Severity.GOOD):
                item.setBackground(bg_color)
            if col in (1, 3):
                item.setTextAlignment(Qt.AlignCenter)
            self.timeline_table.setItem(row, col, item)

    def _should_autoscroll(self, table: QTableWidget) -> bool:
        if not self.chk_autoscroll.isChecked():
            return False
        sb = table.verticalScrollBar()
        if sb is None:
            return False
        return sb.value() >= max(0, sb.maximum() - 12)

    def _append_matching_timeline_rows(self, events: list[TelemetryEvent]) -> None:
        do_scroll = self._should_autoscroll(self.timeline_table)
        added = False
        self.timeline_table.setUpdatesEnabled(False)
        try:
            for ev in events:
                if self._event_matches_filter(ev):
                    self._append_timeline_row(ev)
                    added = True
            while self.timeline_table.rowCount() > _MAX_GUI_EVENTS:
                self.timeline_table.removeRow(0)
        finally:
            self.timeline_table.setUpdatesEnabled(True)
        if added and do_scroll:
            self.timeline_table.scrollToBottom()

    def _rebuild_timeline_table(self) -> None:
        do_scroll = self.chk_autoscroll.isChecked()
        self.timeline_table.setUpdatesEnabled(False)
        try:
            self.timeline_table.setRowCount(0)
            for ev in self._all_events:
                if self._event_matches_filter(ev):
                    self._append_timeline_row(ev)
        finally:
            self.timeline_table.setUpdatesEnabled(True)
        if do_scroll:
            self.timeline_table.scrollToBottom()

    def _append_file_event(self, ev: TelemetryEvent) -> None:
        do_scroll = self._should_autoscroll(self.file_table)
        sev = _coerce_severity(ev.severity)
        fg_hex, _ = SEVERITY_COLORS.get(sev, ("#e5e7eb", "#0d131f"))
        path_text = ev.target or ev.summary
        if ev.summary and ev.target and ev.summary != ev.target:
            path_text = f"{ev.target} ({ev.summary})"

        row = self.file_table.rowCount()
        self.file_table.insertRow(row)
        vals = [format_elapsed_ms(ev.elapsed_ms), sev.value, ev.action or "-", path_text]
        for col, text in enumerate(vals):
            item = QTableWidgetItem(text)
            item.setForeground(QColor(fg_hex))
            self.file_table.setItem(row, col, item)
        while self.file_table.rowCount() > _MAX_GUI_EVENTS:
            self.file_table.removeRow(0)
        self._file_stack.setCurrentIndex(1)
        if do_scroll:
            self.file_table.scrollToBottom()

    def _append_registry_event(self, ev: TelemetryEvent) -> None:
        do_scroll = self._should_autoscroll(self.registry_table)
        sev = _coerce_severity(ev.severity)
        fg_hex, _ = SEVERITY_COLORS.get(sev, ("#e5e7eb", "#0d131f"))
        kv_text = ev.target or ev.summary
        if ev.summary and ev.target and ev.summary not in ev.target:
            kv_text = f"{ev.target} | {ev.summary}"

        row = self.registry_table.rowCount()
        self.registry_table.insertRow(row)
        vals = [format_elapsed_ms(ev.elapsed_ms), sev.value, ev.action or "-", kv_text]
        for col, text in enumerate(vals):
            item = QTableWidgetItem(text)
            item.setForeground(QColor(fg_hex))
            self.registry_table.setItem(row, col, item)
        while self.registry_table.rowCount() > _MAX_GUI_EVENTS:
            self.registry_table.removeRow(0)
        self._reg_stack.setCurrentIndex(1)
        if do_scroll:
            self.registry_table.scrollToBottom()

    def _append_evasion_event(self, ev: TelemetryEvent) -> None:
        do_scroll = self._should_autoscroll(self.evasion_feed_table)
        sev = _coerce_severity(ev.severity)
        cat = _coerce_category(ev.category)
        fg_hex, _ = SEVERITY_COLORS.get(sev, ("#e5e7eb", "#0d131f"))
        proc_col = f"{ev.pid} ({ev.process_name})" if ev.pid is not None else (ev.process_name or "-")
        details = ev.summary or ev.target
        if ev.target and ev.summary and ev.target not in ev.summary:
            details = f"{ev.target} | {ev.summary}"

        row = self.evasion_feed_table.rowCount()
        self.evasion_feed_table.insertRow(row)
        vals = [
            format_elapsed_ms(ev.elapsed_ms),
            cat.value,
            sev.value,
            proc_col,
            ev.action or "-",
            details,
        ]
        for col, text in enumerate(vals):
            item = QTableWidgetItem(text)
            item.setForeground(QColor(fg_hex))
            self.evasion_feed_table.setItem(row, col, item)
        while self.evasion_feed_table.rowCount() > _MAX_GUI_EVENTS:
            self.evasion_feed_table.removeRow(0)
        self._evasion_stack.setCurrentIndex(1)
        if do_scroll:
            self.evasion_feed_table.scrollToBottom()

    def _sync_transitions_table(self, transitions: list[VerdictTransition]) -> None:
        if len(transitions) == self._last_transitions_count:
            return
        if len(transitions) < self._last_transitions_count or self._last_transitions_count < 0:
            self.transitions_table.setRowCount(0)
            start_idx = 0
        else:
            start_idx = self._last_transitions_count

        for tr in transitions[start_idx:]:
            row = self.transitions_table.rowCount()
            self.transitions_table.insertRow(row)
            to_v = _coerce_verdict(tr.to_status)
            _, _, text_hex = VERDICT_COLORS.get(to_v, VERDICT_COLORS[VerdictStatus.IDLE])
            vals = [
                format_elapsed_ms(tr.elapsed_ms),
                _coerce_verdict(tr.from_status).value,
                to_v.value,
                str(tr.score),
                tr.rule_id or "-",
                tr.reason,
            ]
            for col, text in enumerate(vals):
                item = QTableWidgetItem(text)
                if col == 2:
                    item.setForeground(QColor(text_hex))
                self.transitions_table.setItem(row, col, item)
        self._last_transitions_count = len(transitions)

    def _on_copy_ai_prompt_clicked(self) -> None:
        if self._replay_mode and self._replayed_summary is not None:
            from voidbox.core.exporter import build_compact_ai_prompt

            prompt_text = build_compact_ai_prompt(self._replayed_summary).strip()
            cb = QApplication.clipboard()
            if cb is not None and prompt_text:
                cb.setText(prompt_text)
            self.statusBar().showMessage(
                f"Copied compact AI triage prompt ({len(prompt_text)} chars, IOCs defanged) from loaded report."
            )
            return
        builder = getattr(self.controller, "build_ai_prompt_summary", None)
        if not callable(builder):
            self.statusBar().showMessage("AI prompt builder is not available on this controller.")
            return
        try:
            prompt_text = str(builder() or "").strip()
        except Exception as exc:
            self.statusBar().showMessage(f"Failed to build AI prompt: {exc}")
            return
        if not prompt_text:
            self.statusBar().showMessage("No active or completed session data available to copy yet.")
            return
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(prompt_text)
        self.statusBar().showMessage(
            f"Copied compact AI triage prompt ({len(prompt_text)} chars, IOCs defanged) to clipboard."
        )

    def _sync_hits_table(self, hits: list[HeuristicHit]) -> None:
        sig = tuple((h.rule_id, h.mitre_id, h.occurrences, h.score_delta, h.evidence) for h in hits)
        if sig == self._last_hits_sig:
            return
        self._last_hits_sig = sig

        self.hits_table.setRowCount(0)
        for hit in hits:
            row = self.hits_table.rowCount()
            self.hits_table.insertRow(row)
            tier = _coerce_verdict(hit.verdict_tier)
            _, _, text_hex = VERDICT_COLORS.get(tier, VERDICT_COLORS[VerdictStatus.IDLE])
            delta_str = f"+{hit.score_delta}" if hit.score_delta > 0 else str(hit.score_delta)
            mitre_str = hit.mitre_id or "-"
            title_ev = f"{hit.title} | {hit.evidence}" if hit.evidence else hit.title
            vals = [hit.rule_id, mitre_str, tier.value, delta_str, str(hit.occurrences), title_ev]
            for col, text in enumerate(vals):
                item = QTableWidgetItem(text)
                if col == 1 and hit.mitre_id:
                    item.setForeground(QColor("#38bdf8"))
                elif col in (2, 3):
                    item.setForeground(QColor(text_hex))
                self.hits_table.setItem(row, col, item)

    def _sync_process_tree(self, processes: list[ProcessInfo]) -> None:
        sig = tuple((p.pid, p.ppid, p.name, p.status, p.exe_path, p.cmdline, p.exit_code) for p in processes)
        if sig == self._last_procs_sig:
            return
        self._last_procs_sig = sig
        self._latest_processes = list(processes)

        selected_pid = None
        curr = self.process_tree.currentItem()
        if curr is not None:
            try:
                selected_pid = int(curr.text(0))
            except Exception:
                selected_pid = None

        self.process_tree.setUpdatesEnabled(False)
        try:
            self.process_tree.clear()
            items_by_pid: dict[int, QTreeWidgetItem] = {}
            for proc in processes:
                status_text = proc.status
                if proc.exit_code is not None and "exit" not in status_text.lower() and "kill" not in status_text.lower():
                    status_text = f"{status_text} (rc={proc.exit_code})"
                item = QTreeWidgetItem(
                    [
                        str(proc.pid),
                        str(proc.ppid),
                        proc.name or "(unknown)",
                        status_text,
                        proc.exe_path or "-",
                        proc.cmdline or "-",
                    ]
                )
                status_l = status_text.lower()
                if "frozen" in status_l:
                    item.setForeground(3, QColor("#fcd34d"))
                elif "kill" in status_l or "terminat" in status_l or "exit" in status_l:
                    item.setForeground(3, QColor("#fca5a5"))
                else:
                    item.setForeground(3, QColor("#86efac"))
                items_by_pid[proc.pid] = item

            for proc in processes:
                item = items_by_pid[proc.pid]
                parent_item = items_by_pid.get(proc.ppid)
                if parent_item is not None and proc.ppid != proc.pid:
                    parent_item.addChild(item)
                else:
                    self.process_tree.addTopLevelItem(item)

            self.process_tree.expandAll()
            if selected_pid is not None and selected_pid in items_by_pid:
                self.process_tree.setCurrentItem(items_by_pid[selected_pid])
        finally:
            self.process_tree.setUpdatesEnabled(True)

        self._refresh_mem_process_combo(processes)

    def _refresh_mem_process_combo(self, processes: list[ProcessInfo]) -> None:
        current_pid = self.mem_process_combo.currentData()
        self.mem_process_combo.blockSignals(True)
        try:
            self.mem_process_combo.clear()
            self.mem_process_combo.addItem("All Target Processes", None)
            seen: set[int] = set()
            restore_idx = 0
            for proc in processes:
                if proc.pid in seen:
                    continue
                seen.add(proc.pid)
                self.mem_process_combo.addItem(f"PID {proc.pid} - {proc.name or 'unknown'} ({proc.status})", proc.pid)
                if current_pid == proc.pid:
                    restore_idx = self.mem_process_combo.count() - 1
            self.mem_process_combo.setCurrentIndex(restore_idx)
        finally:
            self.mem_process_combo.blockSignals(False)

    def _sync_metadata(self, metadata: Optional[TargetMetadata]) -> None:
        sig = repr(metadata) if metadata is not None else None
        if sig == self._last_metadata_sig:
            return
        self._last_metadata_sig = sig
        self.metadata_view.setPlainText(_format_metadata_text(metadata))

    def _rebuild_network_stream_from_cache(self) -> None:
        self._last_conns_sig = None
        conns, dns_q, tls_sni, fake_reqs = self._net_cache
        self._sync_network_stream(conns, dns_q, tls_sni, fake_reqs)

    def _sync_network_stream(
        self,
        connections: list[NetworkConnInfo],
        dns_queries: list[DnsQueryInfo],
        tls_sni: list[dict[str, Any]],
        fake_net_reqs: list[dict[str, Any]],
    ) -> None:
        self._net_cache = (list(connections), list(dns_queries), list(tls_sni), list(fake_net_reqs))
        proto_filter = str(self.net_proto_combo.currentData() or "ALL").upper()
        needle = self.net_search_edit.text().strip().lower()
        sig = (
            proto_filter,
            needle,
            tuple((c.key, c.state, c.blocked, c.domain, c.last_seen_ms) for c in connections),
            tuple((d.domain, tuple(d.resolved_ips), d.first_seen_ms) for d in dns_queries),
            tuple((str(r.get("protocol", "")), str(r.get("sni") or r.get("host") or ""), str(r.get("remote_ip", "")), str(r.get("remote_port", ""))) for r in tls_sni),
            tuple((str(f.get("method", "")), str(f.get("host", "")), str(f.get("path", ""))) for f in fake_net_reqs),
        )
        if sig == self._last_conns_sig:
            return
        self._last_conns_sig = sig

        # Enrich TCP/UDP connections with IP -> SNI/DNS hostnames
        ip_to_host: dict[str, str] = {}
        for q in dns_queries:
            if q.domain:
                for ip in (q.resolved_ips or []):
                    ip_to_host.setdefault(str(ip), q.domain)
        for rec in tls_sni:
            rip = str(rec.get("remote_ip") or "").strip()
            host = str(rec.get("sni") or rec.get("host") or "").strip()
            if rip and host:
                ip_to_host[rip] = host

        all_rows: list[dict[str, Any]] = []
        for conn in connections:
            host = conn.domain or ip_to_host.get(conn.remote_ip or "", "")
            proto_up = (conn.protocol or "TCP").upper()
            src = f"{conn.local_ip}:{conn.local_port}" if conn.local_ip else str(conn.local_port)
            dst = f"{conn.remote_ip}:{conn.remote_port}" if conn.remote_ip else str(conn.remote_port)
            all_rows.append(
                {
                    "sort_ms": float(conn.first_seen_ms or 0.0),
                    "time": format_elapsed_ms(conn.first_seen_ms),
                    "proto": proto_up,
                    "proc": f"{conn.pid} ({conn.process_name or '?'})",
                    "src": src,
                    "dst": dst,
                    "host": host or "-",
                    "info": conn.state or "-",
                    "status": "[BLOCKED]" if conn.blocked else "[ACTIVE]",
                    "blocked": bool(conn.blocked),
                    "ip": str(conn.remote_ip or ""),
                }
            )

        for rec in tls_sni:
            proto_up = str(rec.get("protocol") or "TLS").upper()
            host = str(rec.get("sni") or rec.get("host") or "-")
            rip = str(rec.get("remote_ip") or "")
            rport = rec.get("remote_port") or ""
            dst = f"{rip}:{rport}" if rip and rport else (rip or "-")
            info = str(rec.get("path") or ("TLS ClientHello SNI" if proto_up == "TLS" else "HTTP Host"))
            all_rows.append(
                {
                    "sort_ms": float(rec.get("elapsed_ms", 0.0) or 0.0),
                    "time": format_elapsed_ms(float(rec.get("elapsed_ms", 0.0) or 0.0)) if rec.get("elapsed_ms") else "--",
                    "proto": proto_up,
                    "proc": "raw-socket",
                    "src": "local",
                    "dst": dst,
                    "host": host,
                    "info": info,
                    "status": "[SNI/HOST]",
                    "blocked": False,
                    "ip": rip,
                }
            )

        for q in dns_queries:
            ips = ", ".join(q.resolved_ips) if q.resolved_ips else "(unresolved)"
            first_ip = str(q.resolved_ips[0]) if q.resolved_ips else ""
            all_rows.append(
                {
                    "sort_ms": float(q.first_seen_ms or 0.0),
                    "time": format_elapsed_ms(q.first_seen_ms),
                    "proto": "DNS",
                    "proc": "OS DNS Cache",
                    "src": "local",
                    "dst": ips,
                    "host": q.domain or "-",
                    "info": f"Query {q.record_type or 'A'}",
                    "status": "[DNS]",
                    "blocked": False,
                    "ip": first_ip,
                }
            )

        for req in fake_net_reqs:
            all_rows.append(
                {
                    "sort_ms": 0.0,
                    "time": "--",
                    "proto": "FAKE NET",
                    "proc": "decoy-proxy",
                    "src": "target",
                    "dst": "127.0.0.1",
                    "host": str(req.get("host") or "127.0.0.1"),
                    "info": f"{req.get('method', 'GET')} {req.get('path', '/')} -> 200 OK",
                    "status": "[FOOLED]",
                    "blocked": False,
                    "ip": "",
                }
            )

        total_all = len(all_rows)
        self.net_hint_label.setText(
            f"{len(connections)} TCP/UDP | {len(tls_sni) + len(fake_net_reqs)} TLS/HTTP | {len(dns_queries)} DNS"
        )

        rows_to_render: list[dict[str, Any]] = []
        for r in all_rows:
            if proto_filter == "BLOCKED":
                if not r["blocked"]:
                    continue
            elif proto_filter != "ALL" and r["proto"] != proto_filter:
                continue
            if needle:
                blob = f"{r['proto']} {r['proc']} {r['src']} {r['dst']} {r['host']} {r['info']} {r['status']}".lower()
                if needle not in blob:
                    continue
            rows_to_render.append(r)

        selected_row = self.connections_table.currentRow()
        sb = self.connections_table.verticalScrollBar()
        scroll_val = sb.value() if sb else 0

        self.connections_table.setUpdatesEnabled(False)
        try:
            self.connections_table.setRowCount(0)
            for r in rows_to_render:
                row = self.connections_table.rowCount()
                self.connections_table.insertRow(row)
                proto_up = r["proto"]
                is_blocked = r["blocked"]
                if is_blocked:
                    row_color = QColor("#fca5a5")
                elif proto_up == "TLS":
                    row_color = QColor("#7dd3fc")
                elif proto_up == "HTTP":
                    row_color = QColor("#86efac")
                elif proto_up == "DNS":
                    row_color = QColor("#5eead4")
                elif proto_up == "FAKE NET":
                    row_color = QColor("#d1d5db")
                else:
                    row_color = None
                vals = [
                    r["time"],
                    proto_up,
                    r["proc"],
                    r["src"],
                    r["dst"],
                    r["host"],
                    r["info"],
                    r["status"],
                ]
                for col, text in enumerate(vals):
                    item = QTableWidgetItem(text)
                    if col == 0 and r["ip"]:
                        item.setData(Qt.UserRole, r["ip"])
                    if row_color is not None and (is_blocked or col in (1, 5, 7)):
                        item.setForeground(row_color)
                    elif col == 7 and text == "[ACTIVE]":
                        item.setForeground(QColor("#86efac"))
                    self.connections_table.setItem(row, col, item)
            if 0 <= selected_row < self.connections_table.rowCount():
                self.connections_table.selectRow(selected_row)
        finally:
            self.connections_table.setUpdatesEnabled(True)

        if sb is not None:
            sb.setValue(min(scroll_val, sb.maximum()))

        self._net_stack.setCurrentIndex(1 if self.connections_table.rowCount() > 0 else 0)
        if total_all > 0 and self.connections_table.rowCount() == 0:
            self._net_empty_label.setText(
                f"No rows match the current filter ({total_all} total network item(s) captured).\n"
                "Clear the protocol or search filter above to view all traffic."
            )
        elif total_all == 0:
            self._net_empty_label.setText(
                "No network activity captured yet.\n\n"
                "Possible reasons:\n"
                "- Target has not made any network requests yet\n"
                "- Outbound network blocking / lockdown is enabled\n"
                "- Target reused an already-running process outside the Job Object"
            )

    def _sync_connections_table(self, connections: list[NetworkConnInfo]) -> None:
        _, dns_q, tls_sni, fake_reqs = self._net_cache
        self._sync_network_stream(connections, dns_q, tls_sni, fake_reqs)

    def _sync_dns_table(self, dns_queries: list[DnsQueryInfo]) -> None:
        sig = tuple((d.domain, d.record_type, tuple(d.resolved_ips), d.first_seen_ms) for d in dns_queries)
        if sig == self._last_dns_sig:
            return
        self._last_dns_sig = sig

        self.dns_table.setUpdatesEnabled(False)
        try:
            self.dns_table.setRowCount(0)
            for q in dns_queries:
                row = self.dns_table.rowCount()
                self.dns_table.insertRow(row)
                ips_str = ", ".join(q.resolved_ips) if q.resolved_ips else "(unresolved)"
                vals = [
                    q.domain or "-",
                    q.record_type or "-",
                    ips_str,
                    format_elapsed_ms(q.first_seen_ms),
                ]
                for col, text in enumerate(vals):
                    item = QTableWidgetItem(text)
                    if col == 0:
                        item.setForeground(QColor("#7dd3fc"))
                    self.dns_table.setItem(row, col, item)
        finally:
            self.dns_table.setUpdatesEnabled(True)

    def _sync_memory_dumps(self, dumps: list[MemoryDumpResult]) -> None:
        selected_pid = self.mem_process_combo.currentData()
        sig = (
            selected_pid,
            tuple(
                (
                    d.pid,
                    d.elapsed_ms,
                    d.bytes_scanned,
                    len(d.urls),
                    len(d.webhooks),
                    len(d.ips),
                    len(d.commands),
                    len(d.registry_paths),
                    len(d.file_paths),
                    len(d.suspicious_apis),
                    len(d.evasion_strings),
                    d.error,
                )
                for d in dumps
            ),
        )
        if sig == self._last_dumps_sig:
            return
        self._last_dumps_sig = sig
        self._render_memory_dumps(dumps)

    def _render_memory_dumps(self, dumps: list[MemoryDumpResult]) -> None:
        selected_pid = self.mem_process_combo.currentData()
        filtered = [d for d in dumps if selected_pid is None or d.pid == selected_pid]

        self.memory_ioc_tree.setUpdatesEnabled(False)
        try:
            self.memory_ioc_tree.clear()
            if not filtered:
                if dumps and selected_pid is not None:
                    self.mem_status_label.setText(f"No memory dumps captured for PID {selected_pid}.")
                elif not dumps:
                    self.mem_status_label.setText("No memory dumps captured yet.")
                self._mem_ioc_stack.setCurrentIndex(0)
                return

            self._mem_ioc_stack.setCurrentIndex(1)

            total_bytes = sum(d.bytes_scanned for d in filtered)
            self.mem_status_label.setText(
                f"Showing {len(filtered)} dump(s) | Scanned {total_bytes / (1024 * 1024):.2f} MB"
            )

            categories: list[tuple[str, str, str]] = [
                ("URLs", "urls", "#7dd3fc"),
                ("Webhooks", "webhooks", "#fca5a5"),
                ("IPs", "ips", "#fcd34d"),
                ("Commands", "commands", "#fca5a5"),
                ("Registry Paths", "registry_paths", "#fcd34d"),
                ("File Paths", "file_paths", "#93c5fd"),
                ("Suspicious APIs", "suspicious_apis", "#fca5a5"),
                ("Evasion Artifacts", "evasion_strings", "#fecaca"),
            ]

            for label, attr, color_hex in categories:
                entries: list[tuple[str, str, str]] = []
                seen_pair: set[tuple[int, str]] = set()
                for d in filtered:
                    proc_tag = f"PID {d.pid} ({d.process_name or 'unknown'})"
                    for val in getattr(d, attr, []) or []:
                        pair = (d.pid, str(val))
                        if pair in seen_pair:
                            continue
                        seen_pair.add(pair)
                        entries.append((str(val), proc_tag, f"@ {format_elapsed_ms(d.elapsed_ms)}"))

                parent = QTreeWidgetItem([f"{label} ({len(entries)})", "", ""])
                parent.setForeground(0, QColor(color_hex))
                font = parent.font(0)
                font.setBold(True)
                parent.setFont(0, font)
                for val, proc_tag, note in entries:
                    child = QTreeWidgetItem([val, proc_tag, note])
                    parent.addChild(child)
                self.memory_ioc_tree.addTopLevelItem(parent)
                if entries:
                    parent.setExpanded(True)

            error_dumps = [d for d in filtered if d.error]
            if error_dumps:
                err_parent = QTreeWidgetItem([f"Scan Errors ({len(error_dumps)})", "", ""])
                err_parent.setForeground(0, QColor("#fca5a5"))
                for d in error_dumps:
                    err_parent.addChild(
                        QTreeWidgetItem([d.error, f"PID {d.pid} ({d.process_name})", ""])
                    )
                self.memory_ioc_tree.addTopLevelItem(err_parent)
                err_parent.setExpanded(True)
        finally:
            self.memory_ioc_tree.setUpdatesEnabled(True)

    def _sync_system_diff(self, diff: Optional[SystemDiff]) -> None:
        sig = repr(diff) if diff is not None else None
        if sig == self._last_diff_sig:
            return
        self._last_diff_sig = sig
        self._render_system_diff(diff)

    def _render_system_diff(self, diff: Optional[SystemDiff]) -> None:
        self.diff_tree.clear()
        if diff is None:
            placeholder = QTreeWidgetItem(
                ["System Diff pending", "Captured automatically when analysis stops (STOP & EXPORT)."]
            )
            placeholder.setForeground(0, QColor("#9ca3af"))
            self.diff_tree.addTopLevelItem(placeholder)
            return

        sections: list[tuple[str, list[str], str]] = [
            ("New Processes", diff.new_processes, "#fcd34d"),
            ("Terminated Processes", diff.terminated_processes, "#9ca3af"),
            ("New Network Endpoints", diff.new_network_endpoints, "#fca5a5"),
            ("Created Files", diff.created_files, "#86efac"),
            ("Modified Files", diff.modified_files, "#fcd34d"),
            ("Deleted Files", diff.deleted_files, "#fca5a5"),
            ("Registry Added", diff.registry_added, "#fcd34d"),
            ("Registry Modified", diff.registry_modified, "#fca5a5"),
            ("Registry Deleted", diff.registry_deleted, "#fca5a5"),
        ]
        for title, items, color_hex in sections:
            node = QTreeWidgetItem([title, f"{len(items)} item(s)"])
            node.setForeground(0, QColor(color_hex))
            font = node.font(0)
            font.setBold(True)
            node.setFont(0, font)
            for val in items:
                node.addChild(QTreeWidgetItem([str(val), ""]))
            self.diff_tree.addTopLevelItem(node)
            if items:
                node.setExpanded(True)

    def _sync_yara_table(self, yara_matches: list[dict[str, Any]]) -> None:
        sig = tuple(
            (str(m.get("rule_name", "")), str(m.get("source_type", "")), str(m.get("target", "")))
            for m in yara_matches
        )
        if sig == self._last_yara_sig:
            return
        self._last_yara_sig = sig
        self.yara_table.setRowCount(0)
        for ym in yara_matches:
            row = self.yara_table.rowCount()
            self.yara_table.insertRow(row)
            sev = str(ym.get("severity") or "HIGH").upper()
            strings_txt = ", ".join(str(s) for s in (ym.get("matched_strings") or [])[:8])
            vals = [
                str(ym.get("rule_name") or ""),
                sev,
                str(ym.get("source_type") or "file"),
                str(ym.get("mitre_id") or "-"),
                str(ym.get("target") or ""),
                strings_txt,
            ]
            for col, text in enumerate(vals):
                item = QTableWidgetItem(text)
                if col == 1:
                    item.setForeground(QColor("#fca5a5" if sev in ("CRITICAL", "HIGH") else "#fcd34d"))
                elif col == 3 and text != "-":
                    item.setForeground(QColor("#38bdf8"))
                self.yara_table.setItem(row, col, item)
        if self.yara_table.rowCount() == 0:
            self._yara_empty_label.setText(self._build_yara_empty_text())
            self._yara_stack.setCurrentIndex(0)
        else:
            self._yara_stack.setCurrentIndex(1)

    def _sync_sni_fakenet_table(
        self,
        tls_sni: list[dict[str, Any]],
        fake_net_reqs: list[dict[str, Any]],
        fake_net_active: bool,
        fake_net_url: str,
    ) -> None:
        if len(fake_net_reqs) > 0:
            self.fakenet_tab_status.setText(
                f"[FAKE NET] Intercepted and answered {len(fake_net_reqs)} request(s) with local decoy 200 OK"
            )
            self.fakenet_tab_status.setStyleSheet("color: #d1d5db; font-weight: bold;")
        elif fake_net_active:
            self.fakenet_tab_status.setText(
                f"FakeNet Decoy: Armed on {fake_net_url or '127.0.0.1'}"
            )
            self.fakenet_tab_status.setStyleSheet("color: #9ca3af;")
        else:
            self.fakenet_tab_status.setText("FakeNet Decoy: Inactive (enable in Settings -> Protection Rules)")
            self.fakenet_tab_status.setStyleSheet("")

        sig = (
            tuple((str(r.get("protocol", "")), str(r.get("sni") or r.get("host") or ""), str(r.get("remote_ip", "")), str(r.get("remote_port", ""))) for r in tls_sni),
            tuple((str(f.get("method", "")), str(f.get("host", "")), str(f.get("path", ""))) for f in fake_net_reqs),
        )
        if sig == self._last_sni_fake_sig:
            return
        self._last_sni_fake_sig = sig
        self.sni_fakenet_table.setRowCount(0)

        for req in fake_net_reqs:
            row = self.sni_fakenet_table.rowCount()
            self.sni_fakenet_table.insertRow(row)
            vals = [
                f"FAKE NET FOOLED ({req.get('method', 'GET')})",
                str(req.get("host") or "127.0.0.1"),
                str(req.get("path") or "/"),
                str(req.get("user_agent") or req.get("body_preview") or "decoy 200 OK served"),
            ]
            for col, text in enumerate(vals):
                item = QTableWidgetItem(text)
                if col == 0:
                    item.setForeground(QColor("#d1d5db"))
                self.sni_fakenet_table.setItem(row, col, item)

        for rec in tls_sni:
            row = self.sni_fakenet_table.rowCount()
            self.sni_fakenet_table.insertRow(row)
            proto = str(rec.get("protocol") or "TLS")
            host = str(rec.get("sni") or rec.get("host") or "")
            remote = f"{rec.get('remote_ip', '')}:{rec.get('remote_port', '')}"
            detail = str(rec.get("path") or "TLS ClientHello SNI")
            vals = [proto, host, remote, detail]
            for col, text in enumerate(vals):
                item = QTableWidgetItem(text)
                if col == 0:
                    item.setForeground(QColor("#7dd3fc"))
                self.sni_fakenet_table.setItem(row, col, item)
        self._sni_stack.setCurrentIndex(1 if self.sni_fakenet_table.rowCount() > 0 else 0)

    def _sync_quarantine_table(self, quarantined_files: list[dict[str, Any]]) -> None:
        sig = tuple(
            (str(q.get("quarantine_name", "")), int(q.get("size_bytes", 0) or 0), str(q.get("sha256", "")))
            for q in quarantined_files
        )
        if sig == self._last_quarantine_sig:
            return
        self._last_quarantine_sig = sig
        self.quarantine_table.setRowCount(0)
        for qf in quarantined_files:
            row = self.quarantine_table.rowCount()
            self.quarantine_table.insertRow(row)
            qname = str(qf.get("quarantine_name") or qf.get("original_name") or "")
            size_txt = f"{int(qf.get('size_bytes', 0) or 0):,} B"
            sha_short = str(qf.get("sha256") or "")[:16]
            orig = str(qf.get("original_path") or "")
            elapsed_txt = format_elapsed_ms(float(qf.get("elapsed_ms", 0.0) or 0.0))
            vals = [qname, size_txt, sha_short, orig, elapsed_txt]
            for col, text in enumerate(vals):
                item = QTableWidgetItem(text)
                if col == 0:
                    item.setData(Qt.UserRole, str(qf.get("quarantine_path") or ""))
                    item.setForeground(QColor("#fcd34d"))
                self.quarantine_table.setItem(row, col, item)
        self._quarantine_stack.setCurrentIndex(1 if self.quarantine_table.rowCount() > 0 else 0)

    # --- Clean Shutdown ---

    def _quit_for_update(self) -> None:
        """Close the main window cleanly so the detached updater can swap files and relaunch."""
        self.close()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def closeEvent(self, event: QCloseEvent) -> None:
        running = False
        try:
            snap = self.controller.get_session_snapshot() or {}
            running = bool(snap.get("running", False))
        except Exception:
            running = False

        if running:
            is_offscreen = os.environ.get("QT_QPA_PLATFORM", "").lower() == "offscreen"
            proceed = True
            if not is_offscreen:
                reply = QMessageBox.question(
                    self,
                    "Stop Active Analysis Session?",
                    "An analysis session is still running.\n\n"
                    "Stop the session, terminate child processes, and clean up VoidBox firewall rules before closing?",
                    QMessageBox.Yes | QMessageBox.Cancel,
                    QMessageBox.Yes,
                )
                proceed = reply == QMessageBox.Yes

            if not proceed:
                event.ignore()
                return

            try:
                self.controller.stop_session()
            except Exception:
                try:
                    if hasattr(self.controller, "firewall"):
                        self.controller.firewall.cleanup_session_rules()
                except Exception:
                    pass

        self._closed = True
        self._update_cancel_requested = True
        if hasattr(self, "snow_overlay") and self.snow_overlay is not None:
            self.snow_overlay.set_snow_enabled(False)
        self._poll_timer.stop()
        event.accept()
