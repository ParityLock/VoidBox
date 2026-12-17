"""Pure-Python YARA-compatible rule scanner with optional yara-python acceleration.

Supports loading standard `.yar` / `.yara` rule files from:
  - <app_dir>/rules/yara/
  - <meipass>/rules/yara/ (frozen PyInstaller bundle)
  - %LOCALAPPDATA%/VoidBox/rules/yara/ (user community rules)

If `yara-python` is installed, native libyara is used automatically; otherwise
VoidBox falls back seamlessly to its built-in pure-Python YARA engine so zero
C-compiler dependencies are required.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
import struct
import threading
import time
from typing import Any, Optional

from voidbox.core.paths import get_app_dir, get_meipass_dir, get_writable_data_dir

try:
    import yara as _native_yara  # type: ignore[import-not-found]
except Exception:
    _native_yara = None


@dataclass
class YaraMatch:
    rule_name: str
    namespace: str
    target: str
    source_type: str = "file"  # "file" | "memory"
    mitre_id: str = ""
    mitre_tactic: str = ""
    severity: str = "HIGH"
    description: str = ""
    matched_strings: list[str] = field(default_factory=list)
    engine: str = "builtin"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_name": self.rule_name,
            "namespace": self.namespace,
            "target": self.target,
            "source_type": self.source_type,
            "mitre_id": self.mitre_id,
            "mitre_tactic": self.mitre_tactic,
            "severity": self.severity,
            "description": self.description,
            "matched_strings": list(self.matched_strings),
            "engine": self.engine,
        }


@dataclass
class _CompiledString:
    ident: str
    patterns: list[re.Pattern[bytes]]


@dataclass
class _BuiltinRule:
    name: str
    namespace: str
    meta: dict[str, Any]
    strings: list[_CompiledString]
    condition: str


_RULE_HEADER_RE = re.compile(
    r"\b(?:private\s+|global\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*([A-Za-z0-9_\s]+))?\s*\{",
    re.MULTILINE,
)
_STRING_DEF_RE = re.compile(
    r"^\s*(\$[A-Za-z0-9_]*)\s*=\s*(.+?)\s*$",
    re.MULTILINE,
)
_META_DEF_RE = re.compile(
    r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"((?:\\.|[^"\\])*)"|(true|false|-?\d+))\s*$',
    re.MULTILINE | re.IGNORECASE,
)


def _is_unescaped_char(text: str, idx: int) -> bool:
    """Return True if text[idx] is preceded by an even number of backslashes (i.e. not escaped)."""
    bs = 0
    j = idx - 1
    while j >= 0 and text[j] == "\\":
        bs += 1
        j -= 1
    return (bs % 2) == 0


def _strip_comments(text: str) -> str:
    # Strip block and line comments outside double-quoted strings and /regex/ literals.
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote = False
    in_regex = False
    while i < n:
        ch = text[i]
        if in_quote:
            if ch == '"' and _is_unescaped_char(text, i):
                in_quote = False
            out.append(ch)
            i += 1
            continue
        if in_regex:
            if ch == "/" and _is_unescaped_char(text, i):
                in_regex = False
            elif ch == "\n":
                in_regex = False
            out.append(ch)
            i += 1
            continue
        if ch == '"' and _is_unescaped_char(text, i):
            in_quote = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                break
            i = end + 2
            out.append(" ")
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i + 2)
            if end == -1:
                break
            i = end
            continue
        if ch == "/":
            # Detect YARA /regex/ literal (typically preceded by `=`)
            prev_non_ws = "".join(out).rstrip()
            if prev_non_ws.endswith("="):
                in_regex = True
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_braced_block(text: str, open_brace_idx: int) -> tuple[str, int]:
    depth = 0
    in_quote = False
    i = open_brace_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"' and _is_unescaped_char(text, i):
            in_quote = not in_quote
        elif not in_quote:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[open_brace_idx + 1 : i], i + 1
        i += 1
    return "", n


def _compile_hex_pattern(hex_body: str) -> Optional[re.Pattern[bytes]]:
    tokens = hex_body.strip().split()
    if not tokens:
        return None
    parts: list[bytes] = []
    for tok in tokens:
        t = tok.strip()
        if not t:
            continue
        if t == "??":
            parts.append(b".")
        elif t.startswith("[") and t.endswith("]"):
            inner = t[1:-1].strip()
            if "-" in inner:
                lo_s, hi_s = inner.split("-", 1)
                lo = min(256, int(lo_s.strip())) if lo_s.strip().isdigit() else 0
                hi = min(256, int(hi_s.strip())) if hi_s.strip().isdigit() else 64
                if hi < lo:
                    hi = lo
                parts.append(f".{{{lo},{hi}}}?".encode("ascii"))
            elif inner.isdigit():
                cnt = min(256, int(inner))
                parts.append(f".{{{cnt}}}".encode("ascii"))
        elif len(t) == 2 and all(c in "0123456789abcdefABCDEF" for c in t):
            bval = bytes([int(t, 16)])
            parts.append(re.escape(bval))
        else:
            return None
    try:
        return re.compile(b"".join(parts), re.DOTALL)
    except re.error:
        return None


def _unescape_yara_string(raw: str) -> str:
    return (
        raw.replace(r"\\", "\x00BSLASH\x00")
        .replace(r"\"", '"')
        .replace(r"\n", "\n")
        .replace(r"\r", "\r")
        .replace(r"\t", "\t")
        .replace("\x00BSLASH\x00", "\\")
    )


def _compile_string_def(ident: str, rhs: str) -> Optional[_CompiledString]:
    rhs_s = rhs.strip()
    patterns: list[re.Pattern[bytes]] = []

    # 1. Quoted string: "..." [nocase] [ascii] [wide] [fullword]
    if rhs_s.startswith('"'):
        m = re.match(r'^"((?:\\.|[^"\\])*)"(.*)$', rhs_s)
        if not m:
            return None
        lit = _unescape_yara_string(m.group(1))
        mods = {tok.lower() for tok in m.group(2).split()}
        flags = re.IGNORECASE if "nocase" in mods else 0
        want_wide = "wide" in mods
        want_ascii = "ascii" in mods or not want_wide
        fullword = "fullword" in mods

        if want_ascii:
            bpat = re.escape(lit.encode("utf-8", errors="ignore"))
            if fullword:
                bpat = rb"(?<![A-Za-z0-9_])" + bpat + rb"(?![A-Za-z0-9_])"
            patterns.append(re.compile(bpat, flags))
        if want_wide:
            wpat = re.escape(lit.encode("utf-16le", errors="ignore"))
            patterns.append(re.compile(wpat, flags))
        return _CompiledString(ident=ident, patterns=patterns) if patterns else None

    # 2. Hex byte sequence: { 4D 5A ?? ... }
    if rhs_s.startswith("{"):
        end_idx = rhs_s.find("}")
        if end_idx > 1:
            cpat = _compile_hex_pattern(rhs_s[1:end_idx])
            if cpat is not None:
                return _CompiledString(ident=ident, patterns=[cpat])
        return None

    # 3. Regex: /pattern/i
    if rhs_s.startswith("/"):
        m = re.match(r"^/((?:\\.|[^/\\])*)/([a-zA-Z]*)(.*)$", rhs_s)
        if not m:
            return None
        rx = m.group(1)
        rflags_str = m.group(2).lower()
        mods = {tok.lower() for tok in m.group(3).split()}
        flags = 0
        if "i" in rflags_str or "nocase" in mods:
            flags |= re.IGNORECASE
        if "s" in rflags_str:
            flags |= re.DOTALL
        try:
            patterns.append(re.compile(rx.encode("utf-8", errors="ignore"), flags))
            return _CompiledString(ident=ident, patterns=patterns)
        except re.error:
            return None

    return None


def _parse_yara_source(source: str, namespace: str) -> list[_BuiltinRule]:
    cleaned = _strip_comments(source)
    rules: list[_BuiltinRule] = []
    pos = 0
    while True:
        m = _RULE_HEADER_RE.search(cleaned, pos)
        if not m:
            break
        rule_name = m.group(1)
        body, next_pos = _extract_braced_block(cleaned, m.end() - 1)
        pos = next_pos
        if not body:
            continue

        # Split body into meta / strings / condition sections (line-anchored so strings like "condition:" don't split)
        section_re = re.compile(r"^\s*(meta|strings|condition)\s*:", re.IGNORECASE | re.MULTILINE)
        matches = list(section_re.finditer(body))
        sections: dict[str, str] = {}
        for idx, sm in enumerate(matches):
            sec_name = sm.group(1).lower()
            start = sm.end()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
            sections[sec_name] = body[start:end].strip()

        if "condition" not in sections:
            continue

        meta: dict[str, Any] = {}
        for mm in _META_DEF_RE.finditer(sections.get("meta", "")):
            k = mm.group(1)
            if mm.group(2) is not None:
                meta[k] = _unescape_yara_string(mm.group(2))
            else:
                raw_v = mm.group(3).lower()
                if raw_v == "true":
                    meta[k] = True
                elif raw_v == "false":
                    meta[k] = False
                else:
                    try:
                        meta[k] = int(raw_v)
                    except ValueError:
                        meta[k] = raw_v

        compiled_strings: list[_CompiledString] = []
        for sm in _STRING_DEF_RE.finditer(sections.get("strings", "")):
            cs = _compile_string_def(sm.group(1), sm.group(2))
            if cs is not None:
                compiled_strings.append(cs)

        rules.append(
            _BuiltinRule(
                name=rule_name,
                namespace=namespace,
                meta=meta,
                strings=compiled_strings,
                condition=sections["condition"].strip(),
            )
        )
    return rules


def _parse_size_literal(tok: str) -> Optional[int]:
    m = re.match(r"^(\d+)(KB|MB|GB)?$", tok.strip(), re.IGNORECASE)
    if not m:
        return None
    val = int(m.group(1))
    unit = (m.group(2) or "").upper()
    if unit == "KB":
        return val * 1024
    if unit == "MB":
        return val * 1024 * 1024
    if unit == "GB":
        return val * 1024 * 1024 * 1024
    return val


_INT_READERS: dict[str, tuple[str, int]] = {
    "uint8": ("<B", 1),
    "int8": ("<b", 1),
    "uint16": ("<H", 2),
    "int16": ("<h", 2),
    "uint32": ("<I", 4),
    "int32": ("<i", 4),
    "uint16be": (">H", 2),
    "int16be": (">h", 2),
    "uint32be": (">I", 4),
    "int32be": (">i", 4),
}


def _parse_int_token(raw: str) -> Optional[int]:
    s = raw.strip().lower()
    try:
        return int(s, 16) if s.startswith("0x") else int(s, 10)
    except ValueError:
        return None


def _eval_condition(condition: str, hit_counts: dict[str, int], data_len: int, data: bytes = b"") -> bool:
    """Safe, dependency-free YARA condition evaluator (no eval())."""
    expr = condition.strip()
    if not expr:
        return False

    # Unsupported external YARA modules (pe.*, elf.*, dotnet.*, hash.*, math.*) cannot be
    # evaluated accurately without libyara; fail closed rather than risking `not pe.imports(...)` FPs.
    if re.search(r"\b(?:pe|elf|dotnet|math|hash|cuckoo|magic)\s*\.", expr, re.IGNORECASE):
        return False

    # Evaluate integer offset readers: e.g. uint16(0) == 0x5A4D or 0x5A4D == uint16(0)
    def _eval_int_cmp(fn_name: str, off_str: str, op: str, val_str: str, swapped: bool = False) -> str:
        spec = _INT_READERS.get(fn_name.lower())
        off = _parse_int_token(off_str)
        rhs = _parse_int_token(val_str)
        if spec is None or off is None or rhs is None or off < 0:
            return "FALSE"
        fmt, width = spec
        if off + width > len(data):
            return "FALSE"
        lhs = int(struct.unpack_from(fmt, data, off)[0])
        a, b = (rhs, lhs) if swapped else (lhs, rhs)
        ops = {"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}
        return "TRUE" if ops.get(op, False) else "FALSE"

    expr = re.sub(
        r"\b(u?int(?:8|16|32)(?:be)?)\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)\s*(==|!=|<=|>=|<|>)\s*(0x[0-9a-fA-F]+|-?\d+)",
        lambda m: _eval_int_cmp(m.group(1), m.group(2), m.group(3), m.group(4), swapped=False),
        expr,
        flags=re.IGNORECASE,
    )
    expr = re.sub(
        r"(0x[0-9a-fA-F]+|-?\d+)\s*(==|!=|<=|>=|<|>)\s*\b(u?int(?:8|16|32)(?:be)?)\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)",
        lambda m: _eval_int_cmp(m.group(3), m.group(4), m.group(2), m.group(1), swapped=True),
        expr,
        flags=re.IGNORECASE,
    )

    # Replace quantifier phrases like "2 of ($a*)", "any of them", "all of them"
    def _replace_of(m: re.Match[str]) -> str:
        quant = m.group(1).lower()
        target = m.group(2).strip()
        if target.lower() == "them":
            selected = list(hit_counts.keys())
        else:
            inner = target.strip("()")
            selected = []
            for item in inner.split(","):
                pat = item.strip()
                if pat.endswith("*"):
                    pref = pat[:-1]
                    selected.extend([k for k in hit_counts if k.startswith(pref)])
                elif pat in hit_counts:
                    selected.append(pat)
        matched_n = sum(1 for k in set(selected) if hit_counts.get(k, 0) > 0)
        total_n = len(set(selected))
        if quant == "any":
            ok = matched_n >= 1
        elif quant == "all":
            ok = total_n > 0 and matched_n == total_n
        elif quant == "none":
            ok = matched_n == 0
        else:
            try:
                ok = matched_n >= int(quant)
            except ValueError:
                ok = False
        return "TRUE" if ok else "FALSE"

    expr = re.sub(
        r"\b(any|all|none|\d+)\s+of\s+(them|\([^)]+\))",
        _replace_of,
        expr,
        flags=re.IGNORECASE,
    )

    # Replace filesize comparisons: filesize < 5MB
    def _replace_filesize(m: re.Match[str]) -> str:
        op = m.group(1)
        rhs = _parse_size_literal(m.group(2))
        if rhs is None:
            return "FALSE"
        if op == "<":
            ok = data_len < rhs
        elif op == "<=":
            ok = data_len <= rhs
        elif op == ">":
            ok = data_len > rhs
        elif op == ">=":
            ok = data_len >= rhs
        elif op == "==":
            ok = data_len == rhs
        else:
            ok = data_len != rhs
        return "TRUE" if ok else "FALSE"

    expr = re.sub(
        r"\bfilesize\s*(<=|>=|==|!=|<|>)\s*(\d+(?:KB|MB|GB)?)\b",
        _replace_filesize,
        expr,
        flags=re.IGNORECASE,
    )

    # Replace #var comparisons: #a >= 2
    def _replace_count(m: re.Match[str]) -> str:
        var = "$" + m.group(1)
        op = m.group(2)
        rhs = int(m.group(3))
        cnt = hit_counts.get(var, 0)
        ops = {
            "<": cnt < rhs,
            "<=": cnt <= rhs,
            ">": cnt > rhs,
            ">=": cnt >= rhs,
            "==": cnt == rhs,
            "!=": cnt != rhs,
        }
        return "TRUE" if ops.get(op, False) else "FALSE"

    expr = re.sub(r"#([A-Za-z0-9_]+)\s*(<=|>=|==|!=|<|>)\s*(\d+)", _replace_count, expr)

    # Replace bare $var references
    def _replace_var(m: re.Match[str]) -> str:
        var = m.group(0)
        return "TRUE" if hit_counts.get(var, 0) > 0 else "FALSE"

    expr = re.sub(r"\$[A-Za-z0-9_]+", _replace_var, expr)

    # Reject if unrecognized identifiers/syntax remain after substituting known primitives
    leftover = re.sub(r"\(|\)|\b(?:TRUE|FALSE|AND|OR|NOT)\b|\s+", "", expr, flags=re.IGNORECASE)
    if leftover:
        return False

    # Tokenize boolean expression: TRUE, FALSE, AND, OR, NOT, (, )
    tokens = re.findall(r"\(|\)|\b(?:TRUE|FALSE|AND|OR|NOT)\b", expr.upper())
    if not tokens:
        return False

    idx = 0

    def parse_or() -> bool:
        nonlocal idx
        left = parse_and()
        while idx < len(tokens) and tokens[idx] == "OR":
            idx += 1
            right = parse_and()
            left = left or right
        return left

    def parse_and() -> bool:
        nonlocal idx
        left = parse_not()
        while idx < len(tokens) and tokens[idx] == "AND":
            idx += 1
            right = parse_not()
            left = left and right
        return left

    def parse_not() -> bool:
        nonlocal idx
        if idx < len(tokens) and tokens[idx] == "NOT":
            idx += 1
            return not parse_not()
        return parse_atom()

    def parse_atom() -> bool:
        nonlocal idx
        if idx >= len(tokens):
            return False
        tok = tokens[idx]
        if tok == "(":
            idx += 1
            val = parse_or()
            if idx < len(tokens) and tokens[idx] == ")":
                idx += 1
            return val
        idx += 1
        return tok == "TRUE"

    try:
        return parse_or()
    except Exception:
        return False


def discover_yara_dirs(extra_dirs: Optional[list[Path]] = None) -> list[Path]:
    candidates: list[Path] = [
        get_app_dir() / "rules" / "yara",
        get_writable_data_dir() / "rules" / "yara",
    ]
    meipass = get_meipass_dir()
    if meipass is not None:
        candidates.append(meipass / "rules" / "yara")
    if extra_dirs:
        candidates.extend(extra_dirs)

    unique: list[Path] = []
    seen: set[str] = set()
    for d in candidates:
        try:
            resolved = d.resolve()
        except Exception:
            resolved = d
        norm = os.path.normcase(str(resolved))
        if norm not in seen and resolved.is_dir():
            seen.add(norm)
            unique.append(resolved)
    return unique


class YaraEngine:
    """Loads `.yar`/`.yara` rules and scans files or memory buffers."""

    def __init__(self, extra_dirs: Optional[list[Path]] = None, force_builtin: bool = False) -> None:
        self._lock = threading.RLock()
        self._extra_dirs = list(extra_dirs or [])
        self._force_builtin = force_builtin
        self._builtin_rules: list[_BuiltinRule] = []
        self._native_rules: Any = None
        self._loaded_files: list[str] = []
        self._engine_name: str = "builtin"
        self.reload()

    @property
    def rule_count(self) -> int:
        with self._lock:
            return len(self._builtin_rules)

    @property
    def engine_name(self) -> str:
        with self._lock:
            return self._engine_name

    @property
    def loaded_files(self) -> list[str]:
        with self._lock:
            return list(self._loaded_files)

    def reload(self) -> int:
        new_builtin: list[_BuiltinRule] = []
        new_native: Any = None
        new_files: list[str] = []
        new_engine: str = "builtin"

        filepaths_map: dict[str, str] = {}
        # Load user custom YARA directory first so user rules take priority on duplicate names
        seen_rule_names: set[str] = set()
        dirs = discover_yara_dirs(self._extra_dirs)
        user_yara = get_writable_data_dir() / "rules" / "yara"
        dirs.sort(key=lambda d: 0 if os.path.normcase(str(d)) == os.path.normcase(str(user_yara)) else 1)

        for ydir in dirs:
            for fp in sorted(ydir.glob("*.yar*")):
                if fp.suffix.lower() not in {".yar", ".yara"} or not fp.is_file():
                    continue
                ns = fp.stem
                try:
                    src = fp.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    continue
                parsed = [r for r in _parse_yara_source(src, namespace=ns) if r.name not in seen_rule_names]
                for r in parsed:
                    seen_rule_names.add(r.name)
                if parsed:
                    new_builtin.extend(parsed)
                    new_files.append(str(fp))
                    filepaths_map[f"{len(filepaths_map)}_{ns}"] = str(fp)

        if not self._force_builtin and _native_yara is not None and filepaths_map:
            try:
                new_native = _native_yara.compile(filepaths=filepaths_map)
                new_engine = "yara-python"
            except Exception:
                new_native = None
                new_engine = "builtin"

        with self._lock:
            self._builtin_rules = new_builtin
            self._native_rules = new_native
            self._loaded_files = new_files
            self._engine_name = new_engine
            return len(self._builtin_rules)

    def scan_bytes(self, data: bytes, target: str, source_type: str = "memory") -> list[YaraMatch]:
        if not data:
            return []

        with self._lock:
            native_rules = self._native_rules
            builtin_snapshot = list(self._builtin_rules)

        if native_rules is not None:
            try:
                raw_matches = native_rules.match(data=data)
                results: list[YaraMatch] = []
                for rm in raw_matches:
                    meta = getattr(rm, "meta", {}) or {}
                    m_strings: list[str] = []
                    for s_obj in getattr(rm, "strings", []) or []:
                        ident = getattr(s_obj, "identifier", "")
                        if ident and ident not in m_strings:
                            m_strings.append(str(ident))
                    results.append(
                        YaraMatch(
                            rule_name=str(rm.rule),
                            namespace=str(getattr(rm, "namespace", "default")),
                            target=target,
                            source_type=source_type,
                            mitre_id=str(meta.get("mitre", "")),
                            mitre_tactic=str(meta.get("mitre_tactic", "")),
                            severity=str(meta.get("severity", "HIGH")).upper(),
                            description=str(meta.get("description", "")),
                            matched_strings=m_strings[:10],
                            engine="yara-python",
                        )
                    )
                return results
            except Exception:
                pass

        # Built-in pure-Python YARA scanner
        data_len = len(data)
        results = []
        for rule in builtin_snapshot:
            hit_counts: dict[str, int] = {}
            matched_idents: list[str] = []
            for cs in rule.strings:
                cnt = 0
                for pat in cs.patterns:
                    # Cap findall per string to avoid pathological slowdown on huge buffers
                    found = 0
                    for _ in pat.finditer(data):
                        found += 1
                        if found >= 8:
                            break
                    cnt += found
                hit_counts[cs.ident] = cnt
                if cnt > 0:
                    matched_idents.append(cs.ident)

            if _eval_condition(rule.condition, hit_counts, data_len, data):
                results.append(
                    YaraMatch(
                        rule_name=rule.name,
                        namespace=rule.namespace,
                        target=target,
                        source_type=source_type,
                        mitre_id=str(rule.meta.get("mitre", "")),
                        mitre_tactic=str(rule.meta.get("mitre_tactic", "")),
                        severity=str(rule.meta.get("severity", "HIGH")).upper(),
                        description=str(rule.meta.get("description", "")),
                        matched_strings=matched_idents[:10],
                        engine="builtin",
                    )
                )
        return results

    def scan_file(self, path: str | Path, max_bytes: int = 8 * 1024 * 1024) -> list[YaraMatch]:
        p = Path(path)
        data: Optional[bytes] = None
        for delay in (0.0, 0.04, 0.09, 0.18):
            if delay > 0.0:
                time.sleep(delay)
            if os.name == "nt":
                try:
                    from voidbox.core.win32_native import read_shared_file_bytes

                    data = read_shared_file_bytes(str(p), max_bytes=max_bytes)
                except Exception:
                    data = None
            if data is None and p.is_file():
                try:
                    with p.open("rb") as fh:
                        data = fh.read(max_bytes)
                except Exception:
                    data = None
            if data:
                break
        if not data:
            return []
        return self.scan_bytes(data, target=str(p), source_type="file")
