"""External JSON/YAML community heuristic rule loader for VoidBox."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from voidbox.core.models import EventCategory, HeuristicRule, VerdictStatus
from voidbox.core.paths import get_app_dir, get_meipass_dir, get_writable_data_dir

try:
    import yaml  # type: ignore[import-untyped]
except Exception:
    yaml = None

_VALID_TIERS = {
    "GOOD": VerdictStatus.GOOD,
    "SUSPICIOUS": VerdictStatus.SUSPICIOUS,
    "DANGEROUS": VerdictStatus.DANGEROUS,
}

_DEFAULT_CATEGORIES = frozenset(
    {
        EventCategory.PROCESS,
        EventCategory.FILE,
        EventCategory.REGISTRY,
        EventCategory.NETWORK,
        EventCategory.DNS,
        EventCategory.MEMORY,
        EventCategory.ETW,
        EventCategory.EVASION,
    }
)


@dataclass(frozen=True)
class CompiledCustomRule:
    """A validated and regex-compiled external behavioral heuristic rule."""

    rule: HeuristicRule
    categories: frozenset[EventCategory]
    pattern: re.Pattern[str]
    source_file: str


def default_rule_dirs() -> list[Path]:
    """Return deduplicated directories searched for external JSON/YAML heuristic rules (user overrides first)."""
    candidates: list[Path] = [
        get_writable_data_dir() / "rules",
        get_app_dir() / "rules",
    ]
    meipass = get_meipass_dir()
    if meipass is not None:
        candidates.append(meipass / "rules")

    out: list[Path] = []
    seen: set[str] = set()
    for cand in candidates:
        try:
            resolved = cand.resolve()
        except Exception:
            resolved = cand
        key = os.path.normcase(str(resolved))
        if key not in seen:
            seen.add(key)
            out.append(resolved)
    return out


def _parse_rule_file(path: Path) -> Any:
    suffix = path.suffix.lower()
    raw_text = path.read_text(encoding="utf-8")
    if suffix == ".json":
        return json.loads(raw_text)
    if suffix in (".yaml", ".yml"):
        if yaml is None:
            return None
        return yaml.safe_load(raw_text)
    return None


def _compile_entry(entry: dict[str, Any], source_file: str) -> Optional[CompiledCustomRule]:
    rule_id = str(entry.get("rule_id") or "").strip()
    title = str(entry.get("title") or "").strip()
    pattern_raw = str(entry.get("pattern") or "").strip()
    tier_raw = str(entry.get("verdict_tier") or "SUSPICIOUS").strip().upper()

    if not rule_id or not title or not pattern_raw:
        return None
    tier = _VALID_TIERS.get(tier_raw)
    if tier is None:
        return None

    try:
        score_delta = int(entry.get("score_delta", 20))
    except (TypeError, ValueError):
        return None
    score_delta = max(0, min(score_delta, 100))

    try:
        compiled = re.compile(pattern_raw, re.IGNORECASE)
    except re.error:
        return None

    raw_cats = entry.get("categories")
    cats: set[EventCategory] = set()
    if isinstance(raw_cats, list) and raw_cats:
        for item in raw_cats:
            try:
                cats.add(EventCategory(str(item).strip().upper()))
            except ValueError:
                continue
    final_cats = frozenset(cats) if cats else _DEFAULT_CATEGORIES

    rule = HeuristicRule(
        rule_id=rule_id,
        title=title,
        verdict_tier=tier,
        score_delta=score_delta,
        description=str(entry.get("description") or f"Custom rule loaded from {Path(source_file).name}").strip(),
        example=str(entry.get("example") or pattern_raw).strip(),
        mitre_id=str(entry.get("mitre_id") or "").strip(),
        mitre_tactic=str(entry.get("mitre_tactic") or "").strip(),
    )
    return CompiledCustomRule(
        rule=rule,
        categories=final_cats,
        pattern=compiled,
        source_file=source_file,
    )


def load_custom_rules(extra_dirs: Optional[list[Path]] = None) -> list[CompiledCustomRule]:
    """Load and compile external JSON/YAML rules from VoidBox rule directories."""
    dirs = list(extra_dirs) if extra_dirs is not None else default_rule_dirs()
    loaded: list[CompiledCustomRule] = []
    seen_ids: set[str] = set()

    user_community = get_writable_data_dir() / "rules" / "community_rules.json"
    skip_bundled_community = False
    if extra_dirs is None and user_community.is_file():
        try:
            up = _parse_rule_file(user_community)
            if isinstance(up, dict) and up.get("override_bundled") is True:
                skip_bundled_community = True
        except Exception:
            pass

    for rule_dir in dirs:
        if not rule_dir.is_dir():
            continue
        files = sorted(
            p
            for p in rule_dir.iterdir()
            if p.is_file() and p.suffix.lower() in (".json", ".yaml", ".yml") and p.name.lower() != "allowlist.json"
        )
        for fpath in files:
            if (
                skip_bundled_community
                and fpath.name.lower() == "community_rules.json"
                and os.path.normcase(str(fpath.resolve())) != os.path.normcase(str(user_community.resolve()))
            ):
                continue
            try:
                payload = _parse_rule_file(fpath)
            except Exception:
                continue
            if payload is None:
                continue
            entries = payload.get("rules", []) if isinstance(payload, dict) else payload
            if not isinstance(entries, list):
                continue
            for item in entries:
                if not isinstance(item, dict):
                    continue
                if item.get("enabled") is False:
                    rid = str(item.get("rule_id") or "").strip()
                    if rid:
                        seen_ids.add(rid)
                    continue
                compiled = _compile_entry(item, str(fpath))
                if compiled is None or compiled.rule.rule_id in seen_ids:
                    continue
                seen_ids.add(compiled.rule.rule_id)
                loaded.append(compiled)

    return loaded
