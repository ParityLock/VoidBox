"""Dark, Any.Run-style PyQt5 theme and verdict color palette for VoidBox.

Public API (imported by main.py / main_window.py / widgets.py):
    DARK_QSS, VERDICT_COLORS, VERDICT_BADGES, SEVERITY_COLORS, PALETTE,
    apply_theme(app), build_qss()

Styling hooks available to widgets:
    QPushButton: objectName PrimaryButton / SuccessButton / WarningButton /
                 DangerButton, or property role = primary|success|warning|danger|ghost
    QLabel:      objectName SectionTitle / PageTitle / MutedLabel / StatusBadge,
                 or property role = title|muted
    QFrame:      objectName Card / Toolbar / Sidebar
    Monospace:   objectName MonospaceView / MonospaceInput

Design rules (avoid text clipping):
    * No font-weight / font-size / letter-spacing on QTabBar::tab - Qt measures
      tab width with the QTabBar font, so per-tab font changes clip the text.
    * No fixed widths anywhere; sizes come from padding + min-height.
    * Font sizes in pt so High-DPI scaling applies.
"""

from __future__ import annotations

import os
import tempfile

from voidbox.core.models import Severity, VerdictStatus

# --------------------------------------------------------------------------- #
# Palette
# --------------------------------------------------------------------------- #
PALETTE: dict[str, str] = {
    "bg": "#0e1117",           # window background
    "surface": "#151a23",      # cards, panes, group boxes
    "surface_alt": "#1b2130",  # inputs, hovered rows, header
    "surface_hi": "#232b3d",   # hover on buttons
    "border": "#262f40",
    "border_hi": "#36415a",
    "text": "#e6e9ef",
    "muted": "#8b95a7",
    "disabled": "#4b5466",
    "accent": "#3b82f6",
    "accent_hi": "#60a5fa",
    "accent_lo": "#1d4ed8",
    "accent_bg": "#1e3a5f",    # selection background
    "good": "#22c55e",
    "warn": "#f59e0b",
    "danger": "#ef4444",
}

# Maps each VerdictStatus to (background_hex, border_hex, text_hex).
VERDICT_COLORS: dict[VerdictStatus, tuple[str, str, str]] = {
    VerdictStatus.IDLE: ("#151a23", "#36415a", "#8b95a7"),
    VerdictStatus.GOOD: ("#0b2a1a", "#22c55e", "#86efac"),
    VerdictStatus.SUSPICIOUS: ("#2b2008", "#f59e0b", "#fcd34d"),
    VerdictStatus.DANGEROUS: ("#2e1010", "#ef4444", "#fca5a5"),
    VerdictStatus.KILLED: ("#3a0c0c", "#dc2626", "#fecaca"),
}

VERDICT_BADGES: dict[VerdictStatus, str] = {
    VerdictStatus.IDLE: "IDLE",
    VerdictStatus.GOOD: "CLEAN",
    VerdictStatus.SUSPICIOUS: "SUSPICIOUS",
    VerdictStatus.DANGEROUS: "MALICIOUS",
    VerdictStatus.KILLED: "KILLED",
}

SEVERITY_COLORS: dict[Severity, tuple[str, str]] = {
    # (foreground_hex, subtle_row_bg_hex)
    Severity.INFO: ("#e6e9ef", "#151a23"),
    Severity.GOOD: ("#86efac", "#0f241a"),
    Severity.LOW: ("#93c5fd", "#132036"),
    Severity.MEDIUM: ("#fcd34d", "#2a2210"),
    Severity.HIGH: ("#fca5a5", "#2e1515"),
    Severity.CRITICAL: ("#fecaca", "#3a1010"),
}

_UI_FONT = '"Segoe UI", "Inter", Arial, sans-serif'
_MONO_FONT = '"Cascadia Mono", Consolas, "Courier New", monospace'


def _button_variant(selector_names: list[str], bg: str, border: str, fg: str,
                    hover_bg: str, pressed_bg: str) -> str:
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
    background-color: {PALETTE['surface']};
    border-color: {PALETTE['border']};
    color: {PALETTE['disabled']};
}}
"""


def build_qss(arrow_down: str | None = None, arrow_up: str | None = None,
              check_mark: str | None = None) -> str:
    """Build the application stylesheet. Optional icon paths enable custom arrows."""
    p = PALETTE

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
    background-color: #3a0c0c;
    color: #fecaca;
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
                 p['accent'], p['accent'], '#ffffff', p['accent_hi'], p['accent_lo'])}
{_button_variant(['QPushButton#SuccessButton', 'QPushButton[role="success"]'],
                 '#14532d', '#22c55e', '#dcfce7', '#166534', '#0f3d22')}
{_button_variant(['QPushButton#WarningButton', 'QPushButton[role="warning"]'],
                 '#4a3206', '#d97706', '#fef3c7', '#5c3f08', '#3a2805')}
{_button_variant(['QPushButton#DangerButton', 'QPushButton[role="danger"]'],
                 '#5b1414', '#dc2626', '#fee2e2', '#7f1d1d', '#450a0a')}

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
    alternate-background-color: #181e29;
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
QSplitter::handle:hover {{
    background-color: {p['accent_bg']};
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
    background-color: #4a5672;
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


_ARROW_DOWN_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10" viewBox="0 0 10 10">'
    '<path d="M1.5 3.5 L5 7 L8.5 3.5" fill="none" stroke="#8b95a7" stroke-width="1.6" '
    'stroke-linecap="round" stroke-linejoin="round"/></svg>'
)
_ARROW_UP_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10" viewBox="0 0 10 10">'
    '<path d="M1.5 6.5 L5 3 L8.5 6.5" fill="none" stroke="#8b95a7" stroke-width="1.6" '
    'stroke-linecap="round" stroke-linejoin="round"/></svg>'
)
_CHECK_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 14 14">'
    '<path d="M3 7.2 L6 10 L11 4" fill="none" stroke="#ffffff" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round"/></svg>'
)


def _write_icons() -> tuple[str | None, str | None, str | None]:
    """Write small SVG icons to a temp dir; return paths (None on failure)."""
    try:
        icon_dir = os.path.join(tempfile.gettempdir(), "voidbox_theme")
        os.makedirs(icon_dir, exist_ok=True)
        paths = []
        for name, svg in (("arrow_down.svg", _ARROW_DOWN_SVG),
                          ("arrow_up.svg", _ARROW_UP_SVG),
                          ("check.svg", _CHECK_SVG)):
            path = os.path.join(icon_dir, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(svg)
            paths.append(path)
        return paths[0], paths[1], paths[2]
    except OSError:
        return None, None, None


DARK_QSS: str = build_qss(*_write_icons())


def apply_theme(app) -> str:
    """Apply Fusion style, dark QPalette, base font and the full stylesheet.

    Returns the stylesheet that was applied. Safe to call once after the
    QApplication is created and before windows are shown.
    """
    from PyQt5.QtGui import QColor, QFont, QPalette
    from PyQt5.QtWidgets import QStyleFactory

    style = QStyleFactory.create("Fusion")
    if style is not None:
        app.setStyle(style)

    p = PALETTE
    pal = QPalette()
    pal.setColor(QPalette.Window, QColor(p["bg"]))
    pal.setColor(QPalette.WindowText, QColor(p["text"]))
    pal.setColor(QPalette.Base, QColor(p["surface"]))
    pal.setColor(QPalette.AlternateBase, QColor("#181e29"))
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

    app.setStyleSheet(DARK_QSS)
    return DARK_QSS
