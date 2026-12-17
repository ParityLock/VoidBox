"""Interactive Windows Explorer Context Menu Manager for VoidBox (HKCU, files only).

Manages three optional right-click actions under HKCU\\Software\\Classes\\*\\shell\\:
  1. VoidBoxVT       -> "Check in VirusTotal (VoidBox)"  (--vt-check "%1")
  2. VoidBoxSamples  -> "Send to VoidBox Samples"        (--send-to-samples "%1")
  3. VoidBoxOpenVT   -> "Open VirusTotal (Upload Page)"  (--open-vt-upload)

On re-launch, detects existing entries and checks whether their command paths need
updating (e.g., after moving VoidBox or upgrading to a new release), allowing the user
to toggle options via checkboxes, update in-place, or remove all entries cleanly.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import sys
from typing import Optional

from PyQt5.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from voidbox.core.paths import get_app_dir, get_meipass_dir
from voidbox.gui.theme import apply_theme
from voidbox.gui.vt_widget import _load_window_icon

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

_SHELL_BASE = r"Software\Classes\*\shell"

CONTEXT_MENU_ITEMS: list[dict[str, str]] = [
    {
        "key": "VoidBoxVT",
        "label": "Check in VirusTotal (VoidBox)",
        "description": "Opens the compact VirusTotal ring widget with auto-upload, cache, and AV breakdown.",
        "args": '--vt-check "%1"',
        "default": "1",
    },
    {
        "key": "VoidBoxSamples",
        "label": "Send to VoidBox Samples",
        "description": r"Copies the selected file(s) directly into C:\SandboxShare\Samples for Windows Sandbox analysis.",
        "args": '--send-to-samples "%1"',
        "default": "1",
    },
    {
        "key": "VoidBoxOpenVT",
        "label": "Open VirusTotal (Upload Page)",
        "description": "Opens the clean VirusTotal web upload page in an independent mini browser window.",
        "args": "--open-vt-upload",
        "default": "0",
    },
]


def resolve_launch_prefix_and_icon(base_dir: Optional[Path] = None) -> tuple[str, str]:
    """Return (command_prefix, icon_path) for either standalone VoidBox.exe or source main.py."""
    if getattr(sys, "frozen", False):
        exe_p = Path(sys.executable).resolve()
        return f'"{exe_p}"', f"{exe_p},0"

    root = (base_dir or get_app_dir()).resolve()
    exe_beside = root / "VoidBox.exe"
    if exe_beside.is_file():
        return f'"{exe_beside}"', f"{exe_beside},0"

    main_py = root / "main.py"
    cand = Path(sys.executable).with_name("pythonw.exe")
    if cand.is_file():
        pyw = str(cand)
    else:
        pyw = shutil.which("pythonw.exe") or sys.executable
    ico = root / "assets" / "voidbox.ico"
    meipass = get_meipass_dir()
    if not ico.is_file() and meipass is not None:
        ico = meipass / "assets" / "voidbox.ico"
    icon_str = str(ico) if ico.is_file() else f"{sys.executable},0"
    return f'"{pyw}" "{main_py}"', icon_str


def build_expected_command(item_args: str, base_dir: Optional[Path] = None) -> str:
    prefix, _ = resolve_launch_prefix_and_icon(base_dir)
    return f"{prefix} {item_args}".strip()


def _delete_reg_tree(root_hive: int, subkey: str) -> bool:
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(root_hive, subkey, 0, winreg.KEY_ALL_ACCESS) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                except OSError:
                    break
                _delete_reg_tree(root_hive, f"{subkey}\\{child}")
        winreg.DeleteKey(root_hive, subkey)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def get_context_menu_status(base_dir: Optional[Path] = None) -> dict[str, dict[str, object]]:
    """Inspect HKCU registry state for all VoidBox context menu entries."""
    status: dict[str, dict[str, object]] = {}
    for item in CONTEXT_MENU_ITEMS:
        key_name = item["key"]
        expected_cmd = build_expected_command(item["args"], base_dir)
        installed = False
        current_cmd = ""
        if winreg is not None and os.name == "nt":
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{_SHELL_BASE}\\{key_name}\\command") as k:
                    val, _ = winreg.QueryValueEx(k, "")
                    current_cmd = str(val or "")
                    installed = True
            except OSError:
                installed = False
        needs_update = installed and (current_cmd.strip().lower() != expected_cmd.strip().lower())
        status[key_name] = {
            "installed": installed,
            "current_cmd": current_cmd,
            "expected_cmd": expected_cmd,
            "needs_update": needs_update,
        }
    return status


def apply_context_menu_selection(selected_keys: set[str], base_dir: Optional[Path] = None) -> tuple[int, int]:
    """Install/update selected keys and remove unselected keys. Returns (installed_count, removed_count)."""
    if winreg is None or os.name != "nt":
        return 0, 0
    prefix, icon_str = resolve_launch_prefix_and_icon(base_dir)
    installed_count = 0
    removed_count = 0

    for item in CONTEXT_MENU_ITEMS:
        key_name = item["key"]
        full_key = f"{_SHELL_BASE}\\{key_name}"
        if key_name in selected_keys:
            cmd = f"{prefix} {item['args']}".strip()
            try:
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, full_key) as k:
                    winreg.SetValueEx(k, "", 0, winreg.REG_SZ, item["label"])
                    winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon_str)
                    winreg.SetValueEx(k, "MultiSelectModel", 0, winreg.REG_SZ, "Player")
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, f"{full_key}\\command") as ck:
                    winreg.SetValueEx(ck, "", 0, winreg.REG_SZ, cmd)
                installed_count += 1
            except OSError:
                continue
        else:
            if _delete_reg_tree(winreg.HKEY_CURRENT_USER, full_key):
                removed_count += 1
    return installed_count, removed_count


def remove_all_context_menu_entries() -> int:
    if winreg is None or os.name != "nt":
        return 0
    removed = 0
    for item in CONTEXT_MENU_ITEMS:
        if _delete_reg_tree(winreg.HKEY_CURRENT_USER, f"{_SHELL_BASE}\\{item['key']}"):
            removed += 1
    return removed


class ContextMenuSetupDialog(QDialog):
    """Checkbox manager for installing, updating, or removing VoidBox right-click options."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("VoidBox Context Menu Setup")
        self.setMinimumWidth(470)
        icon = _load_window_icon()
        if icon is not None:
            self.setWindowIcon(icon)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        title = QLabel("Windows Explorer Right-Click Options (Files Only)")
        title.setStyleSheet("font-size: 11pt; font-weight: 600;")
        root.addWidget(title)

        self.banner_label = QLabel("")
        self.banner_label.setObjectName("MutedLabel")
        self.banner_label.setWordWrap(True)
        root.addWidget(self.banner_label)

        self._checkboxes: dict[str, QCheckBox] = {}
        status = get_context_menu_status()
        any_installed = any(bool(s["installed"]) for s in status.values())
        any_outdated = any(bool(s["needs_update"]) for s in status.values())

        for item in CONTEXT_MENU_ITEMS:
            k = item["key"]
            st = status[k]
            tag = ""
            if st["needs_update"]:
                tag = "  [update available]"
            elif st["installed"]:
                tag = "  [installed]"

            cb = QCheckBox(f"{item['label']}{tag}")
            cb.setStyleSheet("font-weight: 600;")
            if any_installed:
                cb.setChecked(bool(st["installed"]))
            else:
                cb.setChecked(item["default"] == "1")
            root.addWidget(cb)
            self._checkboxes[k] = cb

            desc = QLabel(f"    {item['description']}")
            desc.setObjectName("MutedLabel")
            desc.setWordWrap(True)
            root.addWidget(desc)

        if any_outdated:
            self.banner_label.setText(
                "Existing shortcuts point to an older VoidBox path/version. "
                "Click Apply / Update to refresh them or toggle options below."
            )
        elif any_installed:
            self.banner_label.setText(
                "VoidBox context menu options are already installed. Toggle any checkbox below and click Apply."
            )
        else:
            self.banner_label.setText(
                "Choose which right-click actions to add for files in Windows Explorer (folders are never modified)."
            )

        tip = QLabel(
            "Windows 11 Tip: Hold SHIFT + Right-Click on a file (or click 'Show more options') to see these entries."
        )
        tip.setObjectName("MutedLabel")
        tip.setWordWrap(True)
        root.addWidget(tip)

        self.result_label = QLabel("")
        self.result_label.setWordWrap(True)
        root.addWidget(self.result_label)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.btn_remove_all = QPushButton("Remove All")
        self.btn_remove_all.setObjectName("DangerButton")
        self.btn_remove_all.clicked.connect(self._on_remove_all)
        btn_row.addWidget(self.btn_remove_all)

        btn_row.addStretch(1)

        self.btn_apply = QPushButton("Apply / Update" if any_installed else "Install Selected")
        self.btn_apply.setObjectName("PrimaryButton")
        self.btn_apply.clicked.connect(self._on_apply)
        btn_row.addWidget(self.btn_apply)

        self.btn_close = QPushButton("Close")
        self.btn_close.clicked.connect(self.accept)
        btn_row.addWidget(self.btn_close)
        root.addLayout(btn_row)

    def _on_apply(self) -> None:
        chosen = {k for k, cb in self._checkboxes.items() if cb.isChecked()}
        inst, rem = apply_context_menu_selection(chosen)
        self.result_label.setText(
            f"[OK] Active context menu items: {inst} (removed: {rem}). "
            "Hold SHIFT + Right-Click on any file on Windows 11 to test."
        )
        self._refresh_labels()

    def _on_remove_all(self) -> None:
        rem = remove_all_context_menu_entries()
        for cb in self._checkboxes.values():
            cb.setChecked(False)
        self.result_label.setText(f"[OK] Removed {rem} VoidBox context menu item(s) cleanly.")
        self._refresh_labels()

    def _refresh_labels(self) -> None:
        status = get_context_menu_status()
        for item in CONTEXT_MENU_ITEMS:
            k = item["key"]
            st = status[k]
            tag = "  [installed]" if st["installed"] else ""
            self._checkboxes[k].setText(f"{item['label']}{tag}")


def run_context_menu_setup_gui() -> int:
    app = QApplication.instance() or QApplication([])
    apply_theme(app)
    dlg = ContextMenuSetupDialog()
    dlg.exec_()
    return 0
