"""Multi-theme PyQt5 styling (Dark Legacy, Full Dark OLED, Light) for VoidBox.

Public API (imported by main.py / main_window.py / widgets.py):
    DARK_QSS, VERDICT_COLORS, VERDICT_BADGES, SEVERITY_COLORS, PALETTE,
    BADGE_STYLES, DEFAULT_THEME, THEME_LABELS,
    apply_theme(app, theme_name=None), build_qss(), get_active_theme(),
    get_active_qss(), load_saved_theme(), save_theme_preference(theme_name)

Design rules (avoid text clipping):
    * No font-weight / font-size / letter-spacing on QTabBar::tab - Qt measures
      tab width with the QTabBar font, so per-tab font changes clip the text.
    * No fixed widths anywhere; sizes come from padding + min-height.
    * Font sizes in pt so High-DPI scaling applies.
"""

from __future__ import annotations

import json
import os
import tempfile
from typing import Any

from voidbox.core.models import Severity, VerdictStatus
from voidbox.core.paths import get_writable_data_dir

DEFAULT_THEME = "dark"

THEME_LABELS: dict[str, str] = {
    "dark": "Dark (Legacy)",
    "full_dark": "Full Dark (OLED)",
    "light": "Light",
}

_THEME_SPECS: dict[str, dict[str, Any]] = {
    "dark": {
        "palette": {
            "bg": "#0e1117",
            "surface": "#151a23",
            "surface_alt": "#1b2130",
            "surface_hi": "#232b3d",
            "alt_row": "#181e29",
            "border": "#262f40",
            "border_hi": "#36415a",
            "scroll_hover": "#4a5672",
            "splitter_hover": "#222c3e",
            "text": "#e6e9ef",
            "muted": "#8b95a7",
            "disabled": "#4b5466",
            "accent": "#3b82f6",
            "accent_hi": "#60a5fa",
            "accent_lo": "#1d4ed8",
            "accent_bg": "#1e3a5f",
            "good": "#22c55e",
            "warn": "#f59e0b",
            "danger": "#ef4444",
            "kill_bg": "#3a0c0c",
            "kill_fg": "#fecaca",
            "pill_bg": "#0b0f17",
            "elapsed_fg": "#e5e7eb",
            "countdown_fg": "#93c5fd",
            "countdown_idle_fg": "#9ca3af",
            "btn_success": ("#14532d", "#22c55e", "#dcfce7", "#166534", "#0f3d22"),
            "btn_warning": ("#4a3206", "#d97706", "#fef3c7", "#5c3f08", "#3a2805"),
            "btn_danger": ("#5b1414", "#dc2626", "#fee2e2", "#7f1d1d", "#450a0a"),
        },
        "verdict": {
            VerdictStatus.IDLE: ("#151a23", "#36415a", "#8b95a7"),
            VerdictStatus.GOOD: ("#0b2a1a", "#22c55e", "#86efac"),
            VerdictStatus.SUSPICIOUS: ("#2b2008", "#f59e0b", "#fcd34d"),
            VerdictStatus.DANGEROUS: ("#2e1010", "#ef4444", "#fca5a5"),
            VerdictStatus.KILLED: ("#3a0c0c", "#dc2626", "#fecaca"),
        },
        "severity": {
            Severity.INFO: ("#e6e9ef", "#151a23"),
            Severity.GOOD: ("#86efac", "#0f241a"),
            Severity.LOW: ("#93c5fd", "#132036"),
            Severity.MEDIUM: ("#fcd34d", "#2a2210"),
            Severity.HIGH: ("#fca5a5", "#2e1515"),
            Severity.CRITICAL: ("#fecaca", "#3a1010"),
        },
        "badges": {
            "frozen": ("#451a03", "#fcd34d", "#f59e0b"),
            "admin_on": ("#052e16", "#86efac", "#22c55e"),
            "admin_off": ("#241906", "#fcd34d", "#f59e0b"),
            "sandbox_on": ("#082f49", "#7dd3fc", "#38bdf8"),
            "sandbox_off": ("#1f2937", "#d1d5db", "#4b5563"),
        },
    },
    "full_dark": {
        "palette": {
            "bg": "#000000",
            "surface": "#070709",
            "surface_alt": "#101014",
            "surface_hi": "#18181f",
            "alt_row": "#0b0b0f",
            "border": "#1e1e26",
            "border_hi": "#2e2e3b",
            "scroll_hover": "#424255",
            "splitter_hover": "#1d1d24",
            "text": "#f3f4f6",
            "muted": "#8e95a5",
            "disabled": "#454a57",
            "accent": "#3b82f6",
            "accent_hi": "#60a5fa",
            "accent_lo": "#1d4ed8",
            "accent_bg": "#172d4d",
            "good": "#22c55e",
            "warn": "#f59e0b",
            "danger": "#ef4444",
            "kill_bg": "#2b0606",
            "kill_fg": "#fecaca",
            "pill_bg": "#000000",
            "elapsed_fg": "#f3f4f6",
            "countdown_fg": "#93c5fd",
            "countdown_idle_fg": "#8e95a5",
            "btn_success": ("#0b351c", "#22c55e", "#dcfce7", "#114727", "#072613"),
            "btn_warning": ("#362304", "#d97706", "#fef3c7", "#4a3006", "#291a03"),
            "btn_danger": ("#420b0b", "#dc2626", "#fee2e2", "#5c1111", "#300707"),
        },
        "verdict": {
            VerdictStatus.IDLE: ("#070709", "#2e2e3b", "#8e95a5"),
            VerdictStatus.GOOD: ("#051d11", "#22c55e", "#86efac"),
            VerdictStatus.SUSPICIOUS: ("#1f1604", "#f59e0b", "#fcd34d"),
            VerdictStatus.DANGEROUS: ("#210808", "#ef4444", "#fca5a5"),
            VerdictStatus.KILLED: ("#2b0606", "#dc2626", "#fecaca"),
        },
        "severity": {
            Severity.INFO: ("#f3f4f6", "#070709"),
            Severity.GOOD: ("#86efac", "#061b10"),
            Severity.LOW: ("#93c5fd", "#091526"),
            Severity.MEDIUM: ("#fcd34d", "#1d1606"),
            Severity.HIGH: ("#fca5a5", "#210a0a"),
            Severity.CRITICAL: ("#fecaca", "#2b0606"),
        },
        "badges": {
            "frozen": ("#301302", "#fcd34d", "#f59e0b"),
            "admin_on": ("#032110", "#86efac", "#22c55e"),
            "admin_off": ("#1f1504", "#fcd34d", "#f59e0b"),
            "sandbox_on": ("#052033", "#7dd3fc", "#38bdf8"),
            "sandbox_off": ("#12141a", "#d1d5db", "#3a3f4b"),
        },
    },
    "light": {
        "palette": {
            "bg": "#f3f5f8",
            "surface": "#ffffff",
            "surface_alt": "#eef2f6",
            "surface_hi": "#e2e8f0",
            "alt_row": "#f8fafc",
            "border": "#d0d7de",
            "border_hi": "#94a3b8",
            "scroll_hover": "#64748b",
            "splitter_hover": "#d5e3f2",
            "text": "#0f172a",
            "muted": "#475569",
            "disabled": "#94a3b8",
            "accent": "#2563eb",
            "accent_hi": "#1d4ed8",
            "accent_lo": "#1e40af",
            "accent_bg": "#2563eb",
            "good": "#16a34a",
            "warn": "#d97706",
            "danger": "#dc2626",
            "kill_bg": "#fee2e2",
            "kill_fg": "#991b1b",
            "pill_bg": "#ffffff",
            "elapsed_fg": "#1e293b",
            "countdown_fg": "#1d4ed8",
            "countdown_idle_fg": "#64748b",
            "btn_success": ("#dcfce7", "#16a34a", "#14532d", "#bbf7d0", "#86efac"),
            "btn_warning": ("#fef3c7", "#d97706", "#78350f", "#fde68a", "#fcd34d"),
            "btn_danger": ("#fee2e2", "#dc2626", "#991b1b", "#fecaca", "#fca5a5"),
        },
        "verdict": {
            VerdictStatus.IDLE: ("#ffffff", "#cbd5e1", "#475569"),
            VerdictStatus.GOOD: ("#ecfdf5", "#16a34a", "#166534"),
            VerdictStatus.SUSPICIOUS: ("#fffbeb", "#d97706", "#92400e"),
            VerdictStatus.DANGEROUS: ("#fef2f2", "#dc2626", "#991b1b"),
            VerdictStatus.KILLED: ("#fee2e2", "#b91c1c", "#7f1d1d"),
        },
        "severity": {
            Severity.INFO: ("#0f172a", "#ffffff"),
            Severity.GOOD: ("#166534", "#ecfdf5"),
            Severity.LOW: ("#1d4ed8", "#eff6ff"),
            Severity.MEDIUM: ("#92400e", "#fffbeb"),
            Severity.HIGH: ("#b91c1c", "#fef2f2"),
            Severity.CRITICAL: ("#7f1d1d", "#fee2e2"),
        },
        "badges": {
            "frozen": ("#fef3c7", "#92400e", "#d97706"),
            "admin_on": ("#dcfce7", "#166534", "#16a34a"),
            "admin_off": ("#fef3c7", "#92400e", "#d97706"),
            "sandbox_on": ("#e0f2fe", "#075985", "#0284c7"),
            "sandbox_off": ("#e2e8f0", "#334155", "#94a3b8"),
        },
    },
}

VERDICT_BADGES: dict[VerdictStatus, str] = {
    VerdictStatus.IDLE: "IDLE",
    VerdictStatus.GOOD: "CLEAN",
    VerdictStatus.SUSPICIOUS: "SUSPICIOUS",
    VerdictStatus.DANGEROUS: "MALICIOUS",
    VerdictStatus.KILLED: "KILLED",
}

# Active mutable tables updated in-place on theme switch so existing imports stay in sync.
PALETTE: dict[str, Any] = dict(_THEME_SPECS[DEFAULT_THEME]["palette"])
VERDICT_COLORS: dict[VerdictStatus, tuple[str, str, str]] = dict(_THEME_SPECS[DEFAULT_THEME]["verdict"])
SEVERITY_COLORS: dict[Severity, tuple[str, str]] = dict(_THEME_SPECS[DEFAULT_THEME]["severity"])
BADGE_STYLES: dict[str, tuple[str, str, str]] = dict(_THEME_SPECS[DEFAULT_THEME]["badges"])

_ACTIVE_THEME: str = DEFAULT_THEME
_ACTIVE_QSS: str = ""

_UI_FONT = '"Segoe UI", "Inter", Arial, sans-serif'
_MONO_FONT = '"Cascadia Mono", Consolas, "Courier New", monospace'


def normalize_theme_name(theme_name: str | None) -> str:
    key = (theme_name or "").strip().lower()
    return key if key in _THEME_SPECS else DEFAULT_THEME


def get_active_theme() -> str:
    return _ACTIVE_THEME


def get_active_qss() -> str:
    return _ACTIVE_QSS or DARK_QSS


def _settings_path():
    return get_writable_data_dir() / "ui_settings.json"


def load_saved_theme() -> str:
    try:
        path = _settings_path()
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return normalize_theme_name(str(data.get("theme", DEFAULT_THEME)))
    except Exception:
        pass
    return DEFAULT_THEME


def save_theme_preference(theme_name: str) -> None:
    chosen = normalize_theme_name(theme_name)
    try:
        path = _settings_path()
        data: dict[str, Any] = {}
        if path.is_file():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                data = {}
        data["theme"] = chosen
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass


def _activate_palette(theme_name: str) -> str:
    global _ACTIVE_THEME
    chosen = normalize_theme_name(theme_name)
    spec = _THEME_SPECS[chosen]
    PALETTE.clear()
    PALETTE.update(spec["palette"])
    VERDICT_COLORS.clear()
    VERDICT_COLORS.update(spec["verdict"])
    SEVERITY_COLORS.clear()
    SEVERITY_COLORS.update(spec["severity"])
    BADGE_STYLES.clear()
    BADGE_STYLES.update(spec["badges"])
    _ACTIVE_THEME = chosen
    return chosen


def _button_variant(
    selector_names: list[str],
    bg: str,
    border: str,
    fg: str,
    hover_bg: str,
    pressed_bg: str,
    p: dict[str, Any],
) -> str:
    sel = ", ".join(selector_names)
    hov = ", ".join(f"{s}:hover" for s in selector_names)
    prs = ", ".join(f"{s}:pressed" for s in selector_names)
    dis = ", ".join(f"{s}:disabled" for s in selector_names)
    return f"""
{sel} {{
    background-color: {bg};
    border: 1px solid {border};
    color: {fg};
}}
{hov} {{
    background-color: {hover_bg};
    border-color: {border};
}}
{prs} {{
    background-color: {pressed_bg};
}}
{dis} {{
    background-color: {p['surface']};
    border-color: {p['border']};
    color: {p['disabled']};
}}
"""


def _write_icons(theme_name: str = DEFAULT_THEME, arrow_color: str = "#8b95a7") -> tuple[str | None, str | None, str | None]:
    """Write small SVG icons to a temp dir; return paths (None on failure)."""
    arrow_down_svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10" viewBox="0 0 10 10">'
        f'<path d="M1.5 3.5 L5 7 L8.5 3.5" fill="none" stroke="{arrow_color}" stroke-width="1.6" '
        'stroke-linecap="round" stroke-linejoin="round"/></svg>'
    )
    arrow_up_svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10" viewBox="0 0 10 10">'
        f'<path d="M1.5 6.5 L5 3 L8.5 6.5" fill="none" stroke="{arrow_color}" stroke-width="1.6" '
        'stroke-linecap="round" stroke-linejoin="round"/></svg>'
    )
    check_svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 14 14">'
        '<path d="M3 7.2 L6 10 L11 4" fill="none" stroke="#ffffff" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round"/></svg>'
    )
    try:
        icon_dir = os.path.join(tempfile.gettempdir(), "voidbox_theme", normalize_theme_name(theme_name))
        os.makedirs(icon_dir, exist_ok=True)
        paths = []
        for name, svg in (("arrow_down.svg", arrow_down_svg), ("arrow_up.svg", arrow_up_svg), ("check.svg", check_svg)):
            path = os.path.join(icon_dir, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(svg)
            paths.append(path)
        return paths[0], paths[1], paths[2]
    except OSError:
        return None, None, None


def build_qss(
    arrow_down: str | None = None,
    arrow_up: str | None = None,
    check_mark: str | None = None,
    theme_name: str | None = None,
) -> str:
    """Build the application stylesheet for the given (or active) theme."""
    chosen = normalize_theme_name(theme_name or _ACTIVE_THEME)
    p = _THEME_SPECS[chosen]["palette"]

    if arrow_down is None and arrow_up is None and check_mark is None:
        arrow_down, arrow_up, check_mark = _write_icons(chosen, p["muted"])

    def url(path: str | None) -> str:
        return f'url("{path.replace(os.sep, "/")}")' if path else "none"

    arrow_rules = ""
    if arrow_down:
        arrow_rules += f"""
QComboBox::down-arrow, QSpinBox::down-arrow, QDoubleSpinBox::down-arrow {{
    image: {url(arrow_down)};
    width: 10px;
    height: 10px;
}}
"""
    if arrow_up:
        arrow_rules += f"""
QSpinBox::up-arrow, QDoubleSpinBox::up-arrow {{
    image: {url(arrow_up)};
    width: 10px;
    height: 10px;
}}
"""
    if check_mark:
        arrow_rules += f"""
QCheckBox::indicator:checked, QTreeView::indicator:checked, QTableView::indicator:checked {{
    image: {url(check_mark)};
}}
"""

    s_bg, s_bd, s_fg, s_hv, s_pr = p["btn_success"]
    w_bg, w_bd, w_fg, w_hv, w_pr = p["btn_warning"]
    d_bg, d_bd, d_fg, d_hv, d_pr = p["btn_danger"]

    qss = f"""
/* ---------- base ---------- */
QWidget {{
    background-color: {p['bg']};
    color: {p['text']};
    font-family: {_UI_FONT};
    font-size: 9pt;
}}
QMainWindow::separator {{
    background-color: {p['border']};
    width: 1px;
    height: 1px;
}}
QLabel {{
    background-color: transparent;
}}
QLabel#PageTitle, QLabel[role="title"] {{
    font-size: 13pt;
    font-weight: 600;
    color: {p['text']};
}}
QLabel#SectionTitle {{
    font-size: 10pt;
    font-weight: 600;
    color: {p['accent_hi']};
}}
QLabel#MutedLabel, QLabel[role="muted"] {{
    color: {p['muted']};
}}
QLabel#KillSwitchAlert {{
    background-color: {p['kill_bg']};
    color: {p['kill_fg']};
    border: 1px solid {p['danger']};
    border-radius: 4px;
    padding: 6px 10px;
    font-weight: 600;
}}
QLabel#StatusBadge {{
    background-color: {p['surface_alt']};
    border: 1px solid {p['border']};
    border-radius: 10px;
    padding: 2px 10px;
    font-weight: 600;
    color: {p['muted']};
}}

/* ---------- containers ---------- */
QFrame#Card {{
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-radius: 8px;
}}
QFrame#Toolbar {{
    background-color: {p['surface']};
    border: none;
    border-bottom: 1px solid {p['border']};
}}
QFrame#Sidebar {{
    background-color: {p['surface']};
    border: none;
    border-right: 1px solid {p['border']};
}}
QFrame#Card QLabel, QFrame#Toolbar QLabel, QFrame#Sidebar QLabel,
QGroupBox QLabel {{
    background-color: transparent;
}}
QGroupBox {{
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-radius: 8px;
    margin-top: 14px;
    padding: 14px 10px 10px 10px;
    font-weight: 600;
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px;
    top: 0px;
    padding: 0px 6px;
    color: {p['accent_hi']};
    background-color: {p['bg']};
}}
QScrollArea {{
    border: none;
    background-color: transparent;
}}
QScrollArea > QWidget > QWidget {{
    background-color: transparent;
}}

/* ---------- inputs ---------- */
QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QDoubleSpinBox {{
    background-color: {p['surface_alt']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 6px;
    padding: 4px 8px;
    selection-background-color: {p['accent_bg']};
    selection-color: #ffffff;
}}
QLineEdit, QSpinBox, QDoubleSpinBox {{
    min-height: 22px;
}}
QLineEdit:hover, QPlainTextEdit:hover, QTextEdit:hover,
QSpinBox:hover, QDoubleSpinBox:hover, QComboBox:hover {{
    border-color: {p['border_hi']};
}}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus,
QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus {{
    border-color: {p['accent']};
}}
QLineEdit:disabled, QPlainTextEdit:disabled, QTextEdit:disabled,
QSpinBox:disabled, QDoubleSpinBox:disabled, QComboBox:disabled {{
    background-color: {p['surface']};
    color: {p['disabled']};
    border-color: {p['border']};
}}
QLineEdit[readOnly="true"] {{
    background-color: {p['surface']};
}}
QPlainTextEdit#MonospaceView, QTextEdit#MonospaceView, QLineEdit#MonospaceInput {{
    font-family: {_MONO_FONT};
    font-size: 9pt;
}}
QSpinBox::up-button, QSpinBox::down-button,
QDoubleSpinBox::up-button, QDoubleSpinBox::down-button {{
    subcontrol-origin: border;
    width: 18px;
    border: none;
    border-left: 1px solid {p['border']};
    background-color: transparent;
}}
QSpinBox::up-button, QDoubleSpinBox::up-button {{
    subcontrol-position: top right;
    border-top-right-radius: 6px;
}}
QSpinBox::down-button, QDoubleSpinBox::down-button {{
    subcontrol-position: bottom right;
    border-bottom-right-radius: 6px;
}}
QSpinBox::up-button:hover, QSpinBox::down-button:hover,
QDoubleSpinBox::up-button:hover, QDoubleSpinBox::down-button:hover {{
    background-color: {p['surface_hi']};
}}

/* ---------- combo box ---------- */
QComboBox {{
    background-color: {p['surface_alt']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 6px;
    padding: 4px 30px 4px 8px;
    min-height: 22px;
    combobox-popup: 0;
}}
QComboBox::drop-down {{
    subcontrol-origin: padding;
    subcontrol-position: center right;
    width: 24px;
    border: none;
    border-left: 1px solid {p['border']};
    border-top-right-radius: 6px;
    border-bottom-right-radius: 6px;
    background-color: transparent;
}}
QComboBox::drop-down:hover {{
    background-color: {p['surface_hi']};
}}
QComboBox QAbstractItemView {{
    background-color: {p['surface']};
    color: {p['text']};
    border: 1px solid {p['border_hi']};
    border-radius: 4px;
    padding: 4px;
    outline: 0;
    selection-background-color: {p['accent_bg']};
    selection-color: #ffffff;
}}
QComboBox QAbstractItemView::item {{
    min-height: 24px;
    padding: 2px 8px;
}}

/* ---------- buttons ---------- */
QPushButton, QToolButton {{
    background-color: {p['surface_alt']};
    color: {p['text']};
    border: 1px solid {p['border_hi']};
    border-radius: 6px;
    padding: 6px 14px;
    min-height: 16px;
}}
QPushButton {{
    min-height: 16px;
}}
QPushButton:hover, QToolButton:hover {{
    background-color: {p['surface_hi']};
    border-color: {p['accent']};
}}
QPushButton:pressed, QToolButton:pressed {{
    background-color: {p['surface']};
}}
QPushButton:focus {{
    outline: none;
    border-color: {p['accent']};
}}
QPushButton:disabled, QToolButton:disabled {{
    background-color: {p['surface']};
    color: {p['disabled']};
    border-color: {p['border']};
}}
QPushButton:checked, QToolButton:checked {{
    background-color: {p['accent_bg']};
    border-color: {p['accent']};
    color: #ffffff;
}}
QPushButton[role="ghost"] {{
    background-color: transparent;
    border-color: transparent;
    color: {p['muted']};
}}
QPushButton[role="ghost"]:hover {{
    background-color: {p['surface_alt']};
    color: {p['text']};
}}
QPushButton[compact="true"] {{
    padding: 4px 9px;
    border-radius: 5px;
}}
{_button_variant(['QPushButton#PrimaryButton', 'QPushButton[role="primary"]'],
                 p['accent'], p['accent'], '#ffffff', p['accent_hi'], p['accent_lo'], p)}
{_button_variant(['QPushButton#SuccessButton', 'QPushButton[role="success"]'],
                 s_bg, s_bd, s_fg, s_hv, s_pr, p)}
{_button_variant(['QPushButton#WarningButton', 'QPushButton[role="warning"]'],
                 w_bg, w_bd, w_fg, w_hv, w_pr, p)}
{_button_variant(['QPushButton#DangerButton', 'QPushButton[role="danger"]'],
                 d_bg, d_bd, d_fg, d_hv, d_pr, p)}

/* ---------- check / radio ---------- */
QCheckBox, QRadioButton {{
    spacing: 8px;
    background-color: transparent;
}}
QCheckBox::indicator, QRadioButton::indicator {{
    width: 14px;
    height: 14px;
    border: 1px solid {p['border_hi']};
    background-color: {p['surface_alt']};
}}
QCheckBox::indicator {{
    border-radius: 3px;
}}
QRadioButton::indicator {{
    border-radius: 7px;
}}
QCheckBox::indicator:hover, QRadioButton::indicator:hover {{
    border-color: {p['accent']};
}}
QCheckBox::indicator:checked, QRadioButton::indicator:checked {{
    background-color: {p['accent']};
    border-color: {p['accent']};
}}
QCheckBox:disabled, QRadioButton:disabled {{
    color: {p['disabled']};
}}

/* ---------- tabs (no font changes on ::tab - avoids clipping) ---------- */
QTabWidget::pane {{
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-radius: 6px;
    top: -1px;
}}
QTabWidget::tab-bar {{
    left: 6px;
}}
QTabBar {{
    background-color: transparent;
    qproperty-drawBase: 0;
}}
QTabBar::tab {{
    background-color: transparent;
    color: {p['muted']};
    border: none;
    border-bottom: 2px solid transparent;
    padding: 8px 16px;
    margin-right: 2px;
    min-width: 40px;
}}
QTabBar::tab:hover:!selected {{
    color: {p['text']};
    background-color: {p['surface_alt']};
}}
QTabBar::tab:selected {{
    color: {p['text']};
    background-color: {p['surface']};
    border-bottom: 2px solid {p['accent']};
}}
QTabBar::tab:disabled {{
    color: {p['disabled']};
}}
QTabBar::scroller {{
    width: 24px;
}}
QTabBar QToolButton {{
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-radius: 4px;
    padding: 0px;
    min-height: 0px;
}}

/* ---------- tables / trees / lists ---------- */
QTableWidget, QTableView, QTreeWidget, QTreeView, QListWidget, QListView {{
    background-color: {p['surface']};
    alternate-background-color: {p['alt_row']};
    color: {p['text']};
    gridline-color: {p['border']};
    border: 1px solid {p['border']};
    border-radius: 6px;
    selection-background-color: {p['accent_bg']};
    selection-color: #ffffff;
    outline: 0;
}}
QTableView::item, QTreeView::item, QListView::item {{
    padding: 4px 6px;
    border: none;
}}
QTableView::item:hover, QTreeView::item:hover, QListView::item:hover {{
    background-color: {p['surface_alt']};
}}
QTableView::item:selected, QTreeView::item:selected, QListView::item:selected {{
    background-color: {p['accent_bg']};
    color: #ffffff;
}}
QTableView QTableCornerButton::section {{
    background-color: {p['surface_alt']};
    border: none;
}}
QHeaderView {{
    background-color: transparent;
}}
QHeaderView::section {{
    background-color: {p['surface_alt']};
    color: {p['muted']};
    padding: 6px 8px;
    border: none;
    border-right: 1px solid {p['border']};
    border-bottom: 1px solid {p['border']};
    font-weight: 600;
}}
QHeaderView::section:last {{
    border-right: none;
}}

/* ---------- progress ---------- */
QProgressBar {{
    background-color: {p['surface_alt']};
    border: 1px solid {p['border']};
    border-radius: 6px;
    text-align: center;
    color: {p['text']};
    min-height: 14px;
}}
QProgressBar::chunk {{
    background-color: {p['accent']};
    border-radius: 5px;
}}

/* ---------- splitter ---------- */
QSplitter::handle {{
    background-color: {p['bg']};
}}
QSplitter::handle:horizontal {{
    width: 6px;
}}
QSplitter::handle:vertical {{
    height: 6px;
}}
QSplitter::handle[hoverReveal="true"] {{
    background-color: {p['splitter_hover']};
}}

/* ---------- scrollbars ---------- */
QScrollBar:vertical {{
    background-color: transparent;
    width: 10px;
    margin: 0px;
}}
QScrollBar:horizontal {{
    background-color: transparent;
    height: 10px;
    margin: 0px;
}}
QScrollBar::handle:vertical {{
    background-color: {p['border_hi']};
    min-height: 28px;
    border-radius: 3px;
    margin: 2px;
}}
QScrollBar::handle:horizontal {{
    background-color: {p['border_hi']};
    min-width: 28px;
    border-radius: 3px;
    margin: 2px;
}}
QScrollBar::handle:hover {{
    background-color: {p['scroll_hover']};
}}
QScrollBar::add-line, QScrollBar::sub-line {{
    width: 0px;
    height: 0px;
}}
QScrollBar::add-page, QScrollBar::sub-page {{
    background: none;
}}

/* ---------- menus / bars ---------- */
QMenuBar {{
    background-color: {p['surface']};
    color: {p['text']};
    border-bottom: 1px solid {p['border']};
}}
QMenuBar::item {{
    background: transparent;
    padding: 4px 10px;
}}
QMenuBar::item:selected {{
    background-color: {p['surface_alt']};
}}
QMenu {{
    background-color: {p['surface']};
    color: {p['text']};
    border: 1px solid {p['border_hi']};
    padding: 4px;
}}
QMenu::item {{
    padding: 6px 20px;
    border-radius: 4px;
}}
QMenu::item:selected {{
    background-color: {p['accent_bg']};
    color: #ffffff;
}}
QMenu::separator {{
    height: 1px;
    background-color: {p['border']};
    margin: 4px 6px;
}}
QStatusBar {{
    background-color: {p['surface']};
    color: {p['muted']};
    border-top: 1px solid {p['border']};
}}
QStatusBar QLabel {{
    color: {p['muted']};
    padding: 0px 6px;
}}
QStatusBar::item {{
    border: none;
}}
QToolTip {{
    background-color: {p['surface_alt']};
    color: {p['text']};
    border: 1px solid {p['border_hi']};
    border-radius: 4px;
    padding: 5px 8px;
}}
"""
    return qss + arrow_rules


DARK_QSS: str = build_qss(theme_name=DEFAULT_THEME)
_ACTIVE_QSS = DARK_QSS


def apply_theme(app, theme_name: str | None = None) -> str:
    """Apply Fusion style, QPalette, base font, and stylesheet for the selected theme.

    If `theme_name` is None, loads the saved user preference (defaulting to Dark Legacy).
    """
    global _ACTIVE_QSS
    from PyQt5.QtGui import QColor, QFont, QPalette
    from PyQt5.QtWidgets import QStyleFactory

    chosen = _activate_palette(theme_name if theme_name is not None else load_saved_theme())

    style = QStyleFactory.create("Fusion")
    if style is not None:
        app.setStyle(style)

    p = PALETTE
    pal = QPalette()
    pal.setColor(QPalette.Window, QColor(p["bg"]))
    pal.setColor(QPalette.WindowText, QColor(p["text"]))
    pal.setColor(QPalette.Base, QColor(p["surface"]))
    pal.setColor(QPalette.AlternateBase, QColor(p["alt_row"]))
    pal.setColor(QPalette.ToolTipBase, QColor(p["surface_alt"]))
    pal.setColor(QPalette.ToolTipText, QColor(p["text"]))
    pal.setColor(QPalette.Text, QColor(p["text"]))
    pal.setColor(QPalette.Button, QColor(p["surface_alt"]))
    pal.setColor(QPalette.ButtonText, QColor(p["text"]))
    pal.setColor(QPalette.BrightText, QColor("#ffffff"))
    pal.setColor(QPalette.Highlight, QColor(p["accent_bg"]))
    pal.setColor(QPalette.HighlightedText, QColor("#ffffff"))
    pal.setColor(QPalette.Link, QColor(p["accent_hi"]))
    pal.setColor(QPalette.PlaceholderText, QColor(p["muted"]))
    for role in (QPalette.WindowText, QPalette.Text, QPalette.ButtonText):
        pal.setColor(QPalette.Disabled, role, QColor(p["disabled"]))
    app.setPalette(pal)

    font = QFont("Segoe UI")
    font.setPointSizeF(9.0)
    font.setStyleStrategy(QFont.PreferAntialias)
    app.setFont(font)

    qss = build_qss(theme_name=chosen)
    _ACTIVE_QSS = qss
    app.setStyleSheet(qss)
    try:
        for w in app.topLevelWidgets():
            apply_windows_titlebar_theme(w, chosen)
    except Exception:
        pass
    return qss


def _hex_to_win32_colorref(hex_color: str) -> int:
    clean = (hex_color or "").strip().lstrip("#")
    if len(clean) != 6:
        return 0xFFFFFFFF
    r = int(clean[0:2], 16)
    g = int(clean[2:4], 16)
    b = int(clean[4:6], 16)
    return (b << 16) | (g << 8) | r


def apply_windows_titlebar_theme(widget: Any, theme_name: str | None = None) -> None:
    """Apply Windows 10/11 DWM immersive dark mode & exact caption color to a visible Qt top-level window."""
    if os.name != "nt" or os.environ.get("QT_QPA_PLATFORM", "").lower() == "offscreen":
        return
    if widget is None or not hasattr(widget, "winId"):
        return
    try:
        from PyQt5.QtCore import Qt

        # Never force native HWND creation on hidden/uncreated widgets, menus, tooltips, or combo popups
        # (forcing winId() prematurely on a QDialog or popup can break Win32 modal activation / click routing).
        if not widget.isWindow() or not widget.isVisible():
            return
        wtype = widget.windowFlags() & Qt.WindowType_Mask
        if wtype in (Qt.Popup, Qt.ToolTip, Qt.SplashScreen, Qt.SubWindow):
            return
        if not widget.testAttribute(Qt.WA_WState_Created):
            return

        import ctypes
        from ctypes import wintypes

        hwnd = int(widget.winId())
        if not hwnd:
            return
        dwmapi = ctypes.WinDLL("dwmapi", use_last_error=True)
        dwmapi.DwmSetWindowAttribute.argtypes = [
            wintypes.HWND,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        dwmapi.DwmSetWindowAttribute.restype = ctypes.c_long

        chosen = normalize_theme_name(theme_name or _ACTIVE_THEME)
        is_dark = chosen != "light"
        dark_val = ctypes.c_int(1 if is_dark else 0)
        # DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Win10 20H1+ / Win11), fallback 19 (older Win10)
        hr = dwmapi.DwmSetWindowAttribute(
            wintypes.HWND(hwnd), 20, ctypes.byref(dark_val), ctypes.sizeof(dark_val)
        )
        if hr != 0:
            dwmapi.DwmSetWindowAttribute(
                wintypes.HWND(hwnd), 19, ctypes.byref(dark_val), ctypes.sizeof(dark_val)
            )

        # DWMWA_CAPTION_COLOR = 35 (Win11 22000+): exact titlebar color matching OLED #000000 / Dark / Light
        bg_hex = _THEME_SPECS[chosen]["palette"]["bg"]
        colorref = ctypes.c_uint32(_hex_to_win32_colorref(bg_hex))
        dwmapi.DwmSetWindowAttribute(
            wintypes.HWND(hwnd), 35, ctypes.byref(colorref), ctypes.sizeof(colorref)
        )
    except Exception:
        pass
