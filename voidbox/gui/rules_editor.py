"""In-app Rules, Allowlist, and Custom YARA Editor dialog for VoidBox."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Optional

from PyQt5.QtCore import QUrl
from PyQt5.QtGui import QDesktopServices, QFont
from PyQt5.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from voidbox.core.paths import get_app_dir, get_meipass_dir, get_writable_data_dir
from voidbox.core.yara_engine import _parse_yara_source
from voidbox.gui.theme import get_active_qss

_DEFAULT_ALLOWLIST = json.dumps(
    {
        "schema_version": 1,
        "benign_processes": [],
        "ignored_file_path_fragments": [],
        "ignored_file_extensions": [],
        "ignored_dns_suffixes": [],
    },
    indent=2,
)

_DEFAULT_COMMUNITY_RULES = json.dumps(
    {
        "schema_version": 1,
        "rules": [
            {
                "rule_id": "CUSTOM_EXAMPLE_TEMPLATE",
                "title": "Example Custom Rule (Disabled Template)",
                "verdict_tier": "SUSPICIOUS",
                "score_delta": 20,
                "mitre_id": "T1059",
                "mitre_tactic": "Execution",
                "description": "Edit or replace this template with your own behavioral rule.",
                "example": "Custom regex match example",
                "categories": ["PROCESS", "ETW"],
                "pattern": "^__never_match_template__$",
            }
        ],
    },
    indent=2,
)

_DEFAULT_CUSTOM_YARA = """/* Custom VoidBox YARA rules (saved in %LOCALAPPDATA%\\VoidBox\\rules\\yara\\custom_yara.yar) */

rule Custom_VoidBox_Template
{
    meta:
        description = "Example custom YARA signature template"
        severity = "HIGH"
        mitre = "T1027"
        mitre_tactic = "Defense Evasion"
    strings:
        $marker = "__VOIDBOX_CUSTOM_RULE_TEMPLATE__" ascii wide
    condition:
        any of them
}
"""


def _user_rules_root() -> Path:
    root = get_writable_data_dir() / "rules"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _read_with_fallback(user_path: Path, bundled_rel: str, default_text: str) -> str:
    candidates: list[Path] = [user_path, get_app_dir() / bundled_rel]
    meipass = get_meipass_dir()
    if meipass is not None:
        candidates.append(meipass / bundled_rel)
    for cand in candidates:
        if cand.is_file():
            try:
                return cand.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
    return default_text


class RulesEditorDialog(QDialog):
    """Modal editor for user allowlist.json, community_rules.json, and custom_yara.yar."""

    def __init__(self, controller: Any = None, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.controller = controller
        self.setWindowTitle("VoidBox - Rules, Allowlist & YARA Editor")
        self.resize(860, 620)
        self.setStyleSheet(get_active_qss())

        rules_root = _user_rules_root()
        yara_dir = rules_root / "yara"
        yara_dir.mkdir(parents=True, exist_ok=True)

        self.allowlist_path = rules_root / "allowlist.json"
        self.community_path = rules_root / "community_rules.json"
        self.custom_yara_path = yara_dir / "custom_yara.yar"

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        header = QLabel(
            f"User rules directory: {rules_root}  (overrides and extends bundled rules without modifying app files)"
        )
        header.setWordWrap(True)
        header.setObjectName("MutedLabel")
        layout.addWidget(header)

        self.tabs = QTabWidget()
        mono = QFont("Consolas", 9)

        self.allowlist_edit = QPlainTextEdit()
        self.allowlist_edit.setFont(mono)
        self.allowlist_edit.setPlainText(
            _read_with_fallback(
                self.allowlist_path,
                "rules/allowlist.json",
                _DEFAULT_ALLOWLIST,
            )
        )

        self.community_edit = QPlainTextEdit()
        self.community_edit.setFont(mono)
        self.community_edit.setPlainText(
            _read_with_fallback(
                self.community_path,
                "rules/community_rules.json",
                _DEFAULT_COMMUNITY_RULES,
            )
        )

        self.yara_edit = QPlainTextEdit()
        self.yara_edit.setFont(mono)
        self.yara_edit.setPlainText(
            _read_with_fallback(
                self.custom_yara_path,
                "rules/yara/custom_yara.yar",
                _DEFAULT_CUSTOM_YARA,
            )
        )

        self.tabs.addTab(self.allowlist_edit, "Allowlist (allowlist.json)")
        self.tabs.addTab(self.community_edit, "Community Rules (JSON)")
        self.tabs.addTab(self.yara_edit, "Custom YARA (.yar)")
        layout.addWidget(self.tabs, 1)

        self.status_label = QLabel("Edit rules above and click 'Save & Reload' to validate and apply live.")
        self.status_label.setObjectName("MutedLabel")
        layout.addWidget(self.status_label)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self.btn_open_dir = QPushButton("Open Rules Folder")
        self.btn_validate = QPushButton("Validate Syntax")
        self.btn_save = QPushButton("Save && Reload")
        self.btn_save.setProperty("role", "primary")
        self.btn_close = QPushButton("Close")

        self.btn_open_dir.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(rules_root)))
        )
        self.btn_validate.clicked.connect(self._on_validate_clicked)
        self.btn_save.clicked.connect(self._on_save_clicked)
        self.btn_close.clicked.connect(self.accept)

        btn_row.addWidget(self.btn_open_dir)
        btn_row.addStretch(1)
        btn_row.addWidget(self.btn_validate)
        btn_row.addWidget(self.btn_save)
        btn_row.addWidget(self.btn_close)
        layout.addLayout(btn_row)

    def validate_all(self) -> tuple[bool, str]:
        """Validate JSON and YARA syntax across all three editor tabs."""
        try:
            al = json.loads(self.allowlist_edit.toPlainText())
            if not isinstance(al, dict):
                return False, "allowlist.json must be a JSON object ({...})."
        except Exception as exc:
            return False, f"allowlist.json JSON error: {exc}"

        try:
            cr = json.loads(self.community_edit.toPlainText())
            if not isinstance(cr, (dict, list)):
                return False, "community_rules.json must be a JSON object or list."
            raw_rules = cr.get("rules", []) if isinstance(cr, dict) else cr
            if not isinstance(raw_rules, list):
                return False, "community_rules.json 'rules' field must be a JSON array."
            for idx, item in enumerate(raw_rules, start=1):
                if isinstance(item, dict) and item.get("pattern"):
                    try:
                        re.compile(str(item["pattern"]))
                    except re.error as rex:
                        return False, f"community_rules.json rule #{idx} invalid regex: {rex}"
        except Exception as exc:
            return False, f"community_rules.json JSON error: {exc}"

        yara_src = self.yara_edit.toPlainText().strip()
        if yara_src:
            parsed = _parse_yara_source(yara_src, namespace="custom_yara")
            if not parsed:
                return False, "custom_yara.yar contains no valid YARA rules (check rule/condition syntax)."
            return True, f"Valid JSON + {len(parsed)} custom YARA rule(s) parsed cleanly."
        return True, "Valid JSON (custom YARA file is empty)."

    def _on_validate_clicked(self) -> None:
        ok, msg = self.validate_all()
        self.status_label.setText(msg)
        if not ok:
            QMessageBox.warning(self, "Validation Failed", msg)

    def _on_save_clicked(self) -> None:
        ok, msg = self.validate_all()
        if not ok:
            self.status_label.setText(msg)
            QMessageBox.warning(self, "Cannot Save - Syntax Error", msg)
            return

        try:
            saved_any = False
            if self.allowlist_edit.document().isModified() or not self.allowlist_path.is_file():
                al_obj = json.loads(self.allowlist_edit.toPlainText())
                if isinstance(al_obj, dict):
                    if self.allowlist_edit.document().isModified():
                        al_obj.setdefault("override_bundled", True)
                    al_text = json.dumps(al_obj, indent=2, ensure_ascii=False)
                else:
                    al_text = self.allowlist_edit.toPlainText()
                if self.allowlist_edit.document().isModified():
                    self.allowlist_path.write_text(al_text, encoding="utf-8")
                    self.allowlist_edit.document().setModified(False)
                    saved_any = True

            if self.community_edit.document().isModified():
                cr_obj = json.loads(self.community_edit.toPlainText())
                if isinstance(cr_obj, dict):
                    cr_obj.setdefault("override_bundled", True)
                    cr_text = json.dumps(cr_obj, indent=2, ensure_ascii=False)
                else:
                    cr_text = self.community_edit.toPlainText()
                self.community_path.write_text(cr_text, encoding="utf-8")
                self.community_edit.document().setModified(False)
                saved_any = True

            if self.yara_edit.document().isModified() or not saved_any:
                self.custom_yara_path.write_text(self.yara_edit.toPlainText(), encoding="utf-8")
                self.yara_edit.document().setModified(False)
        except Exception as exc:
            QMessageBox.critical(self, "Save Error", f"Failed to write rule files:\n{exc}")
            return

        reloaded_msg = "Saved to user rules folder."
        if self.controller is not None and hasattr(self.controller, "reload_yara_and_rules"):
            try:
                y_cnt, c_cnt = self.controller.reload_yara_and_rules()
                reloaded_msg = f"Saved and reloaded live ({y_cnt} YARA rules, {c_cnt} custom heuristic rules)."
            except Exception as exc:
                reloaded_msg = f"Saved, but live reload reported: {exc}"

        self.status_label.setText(reloaded_msg)
        QMessageBox.information(self, "Rules Saved", reloaded_msg)
