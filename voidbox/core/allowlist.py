"""External baseline allowlist loader for suppressing Windows OS noise."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from voidbox.core.paths import get_app_dir, get_meipass_dir, get_writable_data_dir


@dataclass
class BaselineAllowlist:
    benign_processes: set[str] = field(default_factory=set)
    ignored_file_path_fragments: list[str] = field(default_factory=list)
    ignored_file_extensions: set[str] = field(default_factory=set)
    ignored_dns_suffixes: list[str] = field(default_factory=list)
    loaded_files: list[str] = field(default_factory=list)

    def is_benign_process(self, process_name: str) -> bool:
        return (process_name or "").strip().lower() in self.benign_processes

    def is_ignored_file(self, full_path: str) -> bool:
        if not full_path:
            return False
        low = full_path.lower()
        _, ext = os.path.splitext(low)
        if ext and ext in self.ignored_file_extensions:
            return True
        return any(frag in low for frag in self.ignored_file_path_fragments)

    def is_ignored_domain(self, domain: str) -> bool:
        low = (domain or "").strip().lower().rstrip(".")
        if not low:
            return False
        for sfx in self.ignored_dns_suffixes:
            clean = sfx.strip().lower().lstrip(".").rstrip(".")
            if clean and (low == clean or low.endswith("." + clean)):
                return True
        return False


def _candidate_allowlist_paths(extra_paths: Optional[list[Path]] = None) -> list[Path]:
    raw: list[Path] = [
        get_app_dir() / "rules" / "allowlist.json",
        get_writable_data_dir() / "rules" / "allowlist.json",
    ]
    meipass = get_meipass_dir()
    if meipass is not None:
        raw.append(meipass / "rules" / "allowlist.json")
    if extra_paths:
        raw.extend(extra_paths)

    unique: list[Path] = []
    seen: set[str] = set()
    for p in raw:
        try:
            resolved = p.resolve()
        except Exception:
            resolved = p
        norm = os.path.normcase(str(resolved))
        if norm not in seen and resolved.is_file():
            seen.add(norm)
            unique.append(resolved)
    return unique


def load_baseline_allowlist(extra_paths: Optional[list[Path]] = None) -> BaselineAllowlist:
    al = BaselineAllowlist()
    frag_seen: set[str] = set()
    dns_seen: set[str] = set()

    user_override = get_writable_data_dir() / "rules" / "allowlist.json"
    candidates = _candidate_allowlist_paths(extra_paths)
    # If the user saved a full authoritative allowlist via RulesEditorDialog (`override_bundled: true`),
    # load only the user override (+ any explicit extra_paths) so deleted entries stay deleted.
    if user_override.is_file():
        try:
            u_payload = json.loads(user_override.read_text(encoding="utf-8"))
            if isinstance(u_payload, dict) and u_payload.get("override_bundled") is True:
                candidates = [user_override.resolve()] + [p.resolve() for p in (extra_paths or []) if p.is_file()]
        except Exception:
            pass

    for path in candidates:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(payload, dict):
            continue
        al.loaded_files.append(str(path))
        for proc in payload.get("benign_processes", []) or []:
            s = str(proc).strip().lower()
            if s:
                al.benign_processes.add(s)
        for ext in payload.get("ignored_file_extensions", []) or []:
            s = str(ext).strip().lower()
            if s:
                al.ignored_file_extensions.add(s if s.startswith(".") else f".{s}")
        for frag in payload.get("ignored_file_path_fragments", []) or []:
            s = str(frag).strip().lower()
            if s and s not in frag_seen:
                frag_seen.add(s)
                al.ignored_file_path_fragments.append(s)
        for sfx in payload.get("ignored_dns_suffixes", []) or []:
            s = str(sfx).strip().lower()
            if s and s not in dns_seen:
                dns_seen.add(s)
                al.ignored_dns_suffixes.append(s)
    return al
