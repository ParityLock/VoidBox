"""Windows Firewall control, IP blacklist management, and live Network/DNS monitor for VoidBox."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable, Optional

import psutil

from voidbox.core import win32_native
from voidbox.core.event_bus import EventBus, utc_now_iso
from voidbox.core.models import DnsQueryInfo, EventCategory, NetworkConnInfo, Severity
from voidbox.core.paths import get_writable_data_dir
from voidbox.monitors.base import BaseMonitor

RULE_PREFIX = "VoidBox_Block_"
LOCKDOWN_RULE_NAME = f"{RULE_PREFIX}Lockdown"

_CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

_DNS_RECORD_TYPES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    64: "SVCB",
    65: "HTTPS",
}

SUSPICIOUS_PORTS: frozenset[int] = frozenset(
    {
        23,
        445,
        1080,
        1337,
        3389,
        4443,
        4444,
        5555,
        5900,
        6666,
        6667,
        6697,
        7777,
        8443,
        9001,
        9050,
        9150,
        12345,
        31337,
    }
)

SUSPICIOUS_TLDS: tuple[str, ...] = (
    ".ru",
    ".su",
    ".top",
    ".xyz",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".pw",
    ".cc",
    ".cn",
    ".onion",
    ".bit",
    ".click",
    ".buzz",
    ".work",
    ".zip",
)

SUSPICIOUS_DOMAIN_KEYWORDS: tuple[str, ...] = (
    "ngrok",
    "duckdns",
    "no-ip",
    "ddns",
    "dynu",
    "hopto",
    "serveo",
    "localtunnel",
    "trycloudflare",
    "pastebin",
    "hastebin",
    "paste.ee",
    "ghostbin",
    "rentry",
    "discord",
    "discordapp",
    "api.telegram.org",
    "webhook.site",
    "pipedream",
    "requestbin",
    "interact.sh",
    "oast.",
    "burpcollaborator",
    "iplogger",
    "grabify",
    "anonfiles",
    "transfer.sh",
)


def _extract_addr(addr_obj: object) -> tuple[str, int]:
    if not addr_obj:
        return "", 0
    if hasattr(addr_obj, "ip") and hasattr(addr_obj, "port"):
        return str(addr_obj.ip), int(addr_obj.port)
    if isinstance(addr_obj, (tuple, list)) and len(addr_obj) >= 2:
        return str(addr_obj[0]), int(addr_obj[1])
    return "", 0


def _conn_proto_name(sock_type: object) -> str:
    if sock_type == socket.SOCK_STREAM:
        return "TCP"
    if sock_type == socket.SOCK_DGRAM:
        return "UDP"
    return str(sock_type)


def _strip_ip_zone(ip: str) -> str:
    return ip.strip().split("%", 1)[0]


def _normalize_ip(ip: str) -> Optional[str]:
    cleaned = _strip_ip_zone(ip)
    if not cleaned:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _is_loopback_ip(ip: str) -> bool:
    cleaned = _strip_ip_zone(ip)
    if cleaned in ("127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _is_public_ip(ip: str) -> bool:
    cleaned = _strip_ip_zone(ip)
    try:
        return ipaddress.ip_address(cleaned).is_global
    except ValueError:
        return False


def _is_elevation_error(text: str) -> bool:
    low = text.lower()
    return (
        "elevation" in low
        or "access is denied" in low
        or "administrator" in low
        or "requires admin" in low
        or "requested operation requires" in low
    )


def _is_no_rules_match(text: str) -> bool:
    low = text.lower()
    return (
        "no rules match" in low
        or "cannot find" in low
        or "не знайдено" in low
        or "немає правил" in low
        or "правила не найдены" in low
        or "не удается найти" in low
    )


def _console_encoding() -> str:
    return "oem" if os.name == "nt" else "utf-8"


def _extract_voidbox_rule_names(netsh_output: str, prefix: str = RULE_PREFIX) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for line in netsh_output.splitlines():
        if ":" not in line:
            continue
        _, val = line.split(":", 1)
        candidate = val.strip()
        if candidate.startswith(prefix) and candidate not in seen:
            seen.add(candidate)
            found.append(candidate)
    return found


def _format_dns_record_type(wtype: int) -> str:
    if wtype <= 0:
        return ""
    return _DNS_RECORD_TYPES.get(wtype, f"TYPE{wtype}")


def _classify_dns_domain(domain: str) -> tuple[Severity, str]:
    low = domain.strip().rstrip(".").lower()
    for tld in SUSPICIOUS_TLDS:
        if low.endswith(tld):
            return Severity.HIGH, f"suspicious TLD ({tld})"
    for kw in SUSPICIOUS_DOMAIN_KEYWORDS:
        if kw in low:
            return Severity.HIGH, f"suspicious domain pattern ({kw})"
    return Severity.MEDIUM, ""


def _parse_ipconfig_displaydns(output: str) -> tuple[list[tuple[str, int]], dict[str, list[str]]]:
    """Parse `ipconfig /displaydns` text into `(domain, rtype)` entries and `{domain: [ips]}`."""
    entries_map: dict[str, int] = {}
    domain_ips: dict[str, list[str]] = {}
    cnames: dict[str, set[str]] = {}

    lines = output.splitlines()
    current_domain: Optional[str] = None
    dash_re = re.compile(r"^\s*-{8,}\s*$")

    for idx, line in enumerate(lines):
        if dash_re.match(line):
            continue
        if idx + 1 < len(lines) and dash_re.match(lines[idx + 1]):
            header = line.strip().rstrip(".").lower()
            if header and " " not in header:
                current_domain = header
                entries_map.setdefault(current_domain, 0)
            continue

        if ":" not in line:
            continue
        left, right = line.split(":", 1)
        left_low = left.lower()
        val = right.strip()
        if not val:
            continue

        if "record name" in left_low or "ім'я запису" in left_low or "имя записи" in left_low:
            rec_dom = val.rstrip(".").lower()
            if rec_dom and "." in rec_dom and " " not in rec_dom:
                current_domain = rec_dom
                entries_map.setdefault(current_domain, 0)
        elif "record type" in left_low or "тип запису" in left_low or "тип записи" in left_low:
            try:
                rtype = int(val)
                if current_domain and entries_map.get(current_domain, 0) == 0:
                    entries_map[current_domain] = rtype
            except ValueError:
                pass
        elif "cname" in left_low:
            target_dom = val.rstrip(".").lower()
            if current_domain and target_dom:
                cnames.setdefault(target_dom, set()).add(current_domain)
                entries_map.setdefault(target_dom, 0)
        elif current_domain:
            norm = _normalize_ip(val)
            if norm:
                ips = domain_ips.setdefault(current_domain, [])
                if norm not in ips:
                    ips.append(norm)
                if entries_map.get(current_domain, 0) == 0:
                    ver = ipaddress.ip_address(norm).version
                    entries_map[current_domain] = 1 if ver == 4 else 28
            elif "." in val and " " not in val and not val[0].isdigit():
                # Locale-independent CNAME target fallback (domain-like RHS after ':')
                cand_dom = val.rstrip(".").lower()
                if cand_dom != current_domain and re.match(r"^[a-z0-9._-]+$", cand_dom):
                    cnames.setdefault(cand_dom, set()).add(current_domain)
                    entries_map.setdefault(cand_dom, 0)

    for _ in range(5):
        changed = False
        for target_dom, aliases in cnames.items():
            target_ips = domain_ips.get(target_dom)
            if not target_ips:
                continue
            for alias in aliases:
                alias_ips = domain_ips.setdefault(alias, [])
                for ip_val in target_ips:
                    if ip_val not in alias_ips:
                        alias_ips.append(ip_val)
                        changed = True
        if not changed:
            break

    ordered_domain_ips = {dom: domain_ips[dom] for dom in entries_map if dom in domain_ips}
    for dom, ips in domain_ips.items():
        if dom not in ordered_domain_ips:
            ordered_domain_ips[dom] = ips
    return list(entries_map.items()), ordered_domain_ips


class FirewallController:
    """Thread-safe Windows Firewall (`netsh`) and persistent IP blacklist controller."""

    RULE_PREFIX = RULE_PREFIX
    LOCKDOWN_RULE_NAME = LOCKDOWN_RULE_NAME

    def __init__(self, blacklist_path: Optional[Path] = None) -> None:
        self._lock = threading.RLock()
        self._netsh_lock = threading.Lock()
        self._blacklist_path: Path = (
            Path(blacklist_path) if blacklist_path is not None else get_writable_data_dir() / "blacklist.json"
        )
        self._session_rules: list[str] = []
        self._lockdown_active = False
        self._blacklist: list[dict[str, str]] = []
        self._blacklisted_ips: set[str] = set()
        self._load_blacklist_locked()

    @property
    def blacklist_path(self) -> Path:
        return self._blacklist_path

    def _load_blacklist_locked(self) -> None:
        self._blacklist = []
        self._blacklisted_ips = set()
        if not self._blacklist_path.is_file():
            return
        try:
            raw = json.loads(self._blacklist_path.read_text(encoding="utf-8"))
        except Exception:
            return
        if not isinstance(raw, list):
            return
        seen: set[str] = set()
        for item in raw:
            if not isinstance(item, dict):
                continue
            norm = _normalize_ip(str(item.get("ip", "")))
            if not norm or norm in seen:
                continue
            seen.add(norm)
            self._blacklist.append(
                {
                    "ip": norm,
                    "reason": str(item.get("reason", "")),
                    "added_iso": str(item.get("added_iso", "")),
                }
            )
            self._blacklisted_ips.add(norm)

    def _save_blacklist_locked(self) -> None:
        self._blacklist_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._blacklist_path.with_suffix(".json.tmp")
        payload = json.dumps(self._blacklist, indent=2, ensure_ascii=False)
        tmp_path.write_text(payload, encoding="utf-8")
        os.replace(tmp_path, self._blacklist_path)

    def _run_netsh(self, args: list[str], timeout: float = 10.0) -> tuple[bool, str]:
        cmd = ["netsh", *args]
        with self._netsh_lock:
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding=_console_encoding(),
                    errors="replace",
                    timeout=timeout,
                    creationflags=_CREATE_NO_WINDOW,
                )
            except subprocess.TimeoutExpired:
                return False, "netsh command timed out"
            except Exception as exc:
                return False, str(exc)

        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        combined = " ".join(part for part in (err, out) if part).strip()
        if proc.returncode == 0:
            return True, out or "Ok."
        return False, combined or f"netsh exited with code {proc.returncode}"

    def _rule_exists(self, rule_name: str) -> bool:
        ok, out = self._run_netsh(
            ["advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
            timeout=5.0,
        )
        return bool(ok and rule_name.lower() in out.lower())

    def _delete_rule(self, rule_name: str) -> tuple[bool, str]:
        if not self._rule_exists(rule_name):
            return True, "Rule not present."
        ok, msg = self._run_netsh(
            ["advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
        )
        if not ok and (_is_no_rules_match(msg) or not self._rule_exists(rule_name)):
            return True, "Rule not present."
        return ok, msg

    def get_blacklist(self) -> list[dict[str, str]]:
        with self._lock:
            return [dict(entry) for entry in self._blacklist]

    def is_ip_blacklisted(self, ip: str) -> bool:
        norm = _normalize_ip(ip)
        if not norm:
            return False
        with self._lock:
            return norm in self._blacklisted_ips

    def _make_exe_rule_name(self, resolved_exe: str, stem: str) -> str:
        sanitized = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-") or "app"
        sanitized = sanitized[:32]
        short_hash = hashlib.sha256(resolved_exe.lower().encode("utf-8")).hexdigest()[:8]
        return f"{self.RULE_PREFIX}App_{sanitized}_{short_hash}"

    def block_executable_outbound(self, exe_path: str) -> tuple[bool, str]:
        """Add a session outbound block rule for a specific executable path."""
        if not exe_path:
            return False, "Executable path is empty."
        exe = Path(exe_path)
        if not exe.is_file():
            return False, f"Executable does not exist: {exe_path}"
        try:
            resolved_exe = str(exe.resolve())
        except Exception:
            resolved_exe = os.path.abspath(exe_path)

        rule_name = self._make_exe_rule_name(resolved_exe, exe.stem)
        with self._lock:
            if rule_name in self._session_rules:
                return True, f"Executable outbound already blocked this session ({rule_name})"

        ok, msg = self._run_netsh(
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={rule_name}",
                "dir=out",
                "action=block",
                f"program={resolved_exe}",
                "enable=yes",
            ]
        )
        if not ok:
            if _is_elevation_error(msg) or not win32_native.is_admin():
                return False, f"Requires Administrator privileges to block executable outbound: {msg}"
            return False, f"Failed to block executable outbound: {msg}"

        with self._lock:
            if rule_name not in self._session_rules:
                self._session_rules.append(rule_name)
        return True, f"Blocked outbound traffic for {exe.name} ({rule_name})"

    def enable_strict_outbound_lockdown(self) -> tuple[bool, str]:
        """Enable rule-based sandbox-wide outbound lockdown while preserving loopback traffic."""
        with self._lock:
            if self._lockdown_active:
                return True, f"Strict outbound lockdown already active ({self.LOCKDOWN_RULE_NAME})"

        ok, msg = self._run_netsh(
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={self.LOCKDOWN_RULE_NAME}",
                "dir=out",
                "action=block",
                "remoteip=0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255",
                "enable=yes",
            ]
        )
        if not ok:
            if _is_elevation_error(msg) or not win32_native.is_admin():
                return False, f"Requires Administrator privileges for strict outbound lockdown: {msg}"
            return False, f"Failed to enable strict outbound lockdown: {msg}"

        with self._lock:
            self._lockdown_active = True
        return True, f"Strict outbound lockdown enabled (loopback preserved via {self.LOCKDOWN_RULE_NAME})"

    def disable_strict_outbound_lockdown(self) -> tuple[bool, str]:
        """Delete the strict outbound lockdown rule to restore normal outbound traffic."""
        ok, msg = self._delete_rule(self.LOCKDOWN_RULE_NAME)
        if not ok:
            if _is_elevation_error(msg) or not win32_native.is_admin():
                return False, f"Requires Administrator privileges to disable lockdown: {msg}"
            return False, f"Failed to disable strict outbound lockdown: {msg}"

        with self._lock:
            self._lockdown_active = False
        return True, "Strict outbound lockdown disabled."

    def _kill_active_tcp_for_ip(
        self,
        norm_ip: str,
        active_conns: Optional[list[NetworkConnInfo]] = None,
    ) -> int:
        killed = 0
        try:
            addr_obj = ipaddress.ip_address(norm_ip)
        except ValueError:
            return 0
        if addr_obj.version != 4:
            return 0

        if active_conns is not None:
            for conn in active_conns:
                if "TCP" not in conn.protocol.upper():
                    continue
                if _normalize_ip(conn.remote_ip) != norm_ip:
                    continue
                if conn.local_ip and conn.local_port > 0 and conn.remote_port > 0:
                    if win32_native.kill_tcp_connection(
                        conn.local_ip,
                        conn.local_port,
                        norm_ip,
                        conn.remote_port,
                    ):
                        killed += 1
            return killed

        try:
            raw_conns = psutil.net_connections(kind="inet")
        except Exception:
            return 0

        for raw in raw_conns:
            if raw.type != socket.SOCK_STREAM or not raw.raddr or not raw.laddr:
                continue
            r_ip_raw, r_port = _extract_addr(raw.raddr)
            if _normalize_ip(r_ip_raw) != norm_ip:
                continue
            l_ip_raw, l_port = _extract_addr(raw.laddr)
            l_ip = _strip_ip_zone(l_ip_raw)
            if l_ip and l_port > 0 and r_port > 0:
                if win32_native.kill_tcp_connection(l_ip, l_port, norm_ip, r_port):
                    killed += 1
        return killed

    def block_ip(
        self,
        ip: str,
        reason: str = "",
        active_conns: Optional[list[NetworkConnInfo]] = None,
    ) -> tuple[bool, str]:
        """Persist IP to blacklist.json, add in/out firewall rules, and sever active TCP sockets."""
        norm_ip = _normalize_ip(ip)
        if not norm_ip:
            return False, f"Invalid IP address: {ip}"

        clean_reason = reason.strip()
        with self._lock:
            existing = next((item for item in self._blacklist if item["ip"] == norm_ip), None)
            if existing is None:
                self._blacklist.append(
                    {
                        "ip": norm_ip,
                        "reason": clean_reason,
                        "added_iso": utc_now_iso(),
                    }
                )
                self._blacklisted_ips.add(norm_ip)
            elif clean_reason:
                existing["reason"] = clean_reason
            try:
                self._save_blacklist_locked()
            except Exception as exc:
                return False, f"Failed to persist {norm_ip} to blacklist.json: {exc}"

        killed = self._kill_active_tcp_for_ip(norm_ip, active_conns=active_conns)

        out_rule = f"{self.RULE_PREFIX}IP_Out_{norm_ip}"
        in_rule = f"{self.RULE_PREFIX}IP_In_{norm_ip}"

        ok_out, msg_out = self._run_netsh(
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={out_rule}",
                "dir=out",
                "action=block",
                f"remoteip={norm_ip}",
                "enable=yes",
            ]
        )
        ok_in, msg_in = self._run_netsh(
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={in_rule}",
                "dir=in",
                "action=block",
                f"remoteip={norm_ip}",
                "enable=yes",
            ]
        )

        if ok_out and ok_in:
            if killed:
                return True, f"Blocked IP {norm_ip} in Windows Firewall and severed {killed} active TCP connection(s)."
            return True, f"Blocked IP {norm_ip} in Windows Firewall and VoidBox blacklist."

        err_msg = msg_out if not ok_out else msg_in
        kill_note = f" (severed {killed} active TCP connection(s))" if killed else ""
        return (
            False,
            f"Added to VoidBox blacklist, but Windows Firewall rule failed (requires Admin): {err_msg}{kill_note}",
        )

    def unblock_ip(self, ip: str) -> tuple[bool, str]:
        """Remove an IP from Windows Firewall rules and blacklist.json."""
        norm_ip = _normalize_ip(ip) or ip.strip()
        if not norm_ip:
            return False, "IP address is empty."

        out_rule = f"{self.RULE_PREFIX}IP_Out_{norm_ip}"
        in_rule = f"{self.RULE_PREFIX}IP_In_{norm_ip}"

        ok_out, msg_out = self._delete_rule(out_rule)
        ok_in, msg_in = self._delete_rule(in_rule)

        with self._lock:
            self._blacklist = [item for item in self._blacklist if item["ip"] != norm_ip]
            self._blacklisted_ips.discard(norm_ip)
            try:
                self._save_blacklist_locked()
            except Exception as exc:
                return False, f"Removed firewall rules, but failed saving blacklist.json: {exc}"

        if ok_out and ok_in:
            return True, f"Unblocked IP {norm_ip}."

        err_msg = msg_out if not ok_out else msg_in
        return (
            False,
            f"Removed {norm_ip} from VoidBox blacklist, but Windows Firewall rule removal failed (requires Admin): {err_msg}",
        )

    def cleanup_session_rules(self) -> tuple[bool, str]:
        """Delete session executable rules and strict lockdown rule, keeping the IP blacklist intact."""
        with self._lock:
            rules = list(self._session_rules)
            if self._lockdown_active:
                rules.append(self.LOCKDOWN_RULE_NAME)

        if not rules:
            return True, "No active session firewall rules to clean up."

        errors: list[str] = []
        deleted_rules: set[str] = set()
        for rule_name in rules:
            ok, msg = self._delete_rule(rule_name)
            if ok:
                deleted_rules.add(rule_name)
            else:
                errors.append(f"{rule_name}: {msg}")

        with self._lock:
            self._session_rules = [r for r in self._session_rules if r not in deleted_rules]
            if self.LOCKDOWN_RULE_NAME in deleted_rules:
                self._lockdown_active = False

        if errors:
            return False, f"Partial session rule cleanup failure (requires Admin): {errors[0]}"
        return True, f"Cleaned up {len(deleted_rules)} session firewall rule(s)."

    def clear_all_voidbox_rules(self) -> tuple[bool, str]:
        """Purge all VoidBox_Block_ firewall rules and clear blacklist.json."""
        with self._lock:
            session_rules_copy = list(self._session_rules)
            lockdown_was_active = self._lockdown_active
            known_rules: set[str] = set(session_rules_copy)
            known_rules.add(self.LOCKDOWN_RULE_NAME)
            for item in self._blacklist:
                ip_val = item.get("ip", "")
                if ip_val:
                    known_rules.add(f"{self.RULE_PREFIX}IP_Out_{ip_val}")
                    known_rules.add(f"{self.RULE_PREFIX}IP_In_{ip_val}")

        ok_show, show_out = self._run_netsh(["advfirewall", "firewall", "show", "rule", "name=all"])
        if ok_show:
            rules_to_delete = set(_extract_voidbox_rule_names(show_out, self.RULE_PREFIX))
            rules_to_delete.update(session_rules_copy)
            if lockdown_was_active:
                rules_to_delete.add(self.LOCKDOWN_RULE_NAME)
        else:
            rules_to_delete = known_rules

        errors: list[str] = []
        deleted_count = 0
        for rule_name in sorted(rules_to_delete):
            ok, msg = self._delete_rule(rule_name)
            if ok:
                deleted_count += 1
            else:
                errors.append(f"{rule_name}: {msg}")

        with self._lock:
            self._session_rules.clear()
            self._lockdown_active = False
            self._blacklist.clear()
            self._blacklisted_ips.clear()
            try:
                self._save_blacklist_locked()
            except Exception as exc:
                return False, f"Failed to clear blacklist.json: {exc}"

        if errors:
            return (
                False,
                f"Cleared VoidBox blacklist, but Windows Firewall purge failed (requires Admin): {errors[0]}",
            )
        return True, f"Purged {deleted_count} VoidBox firewall rule(s) and cleared IP blacklist."


class NetworkAndDnsMonitor(BaseMonitor):
    """Background monitor polling tracked PID network sockets (250ms) and Windows DNS cache (500ms)."""

    CONN_POLL_INTERVAL_S = 0.25
    DNS_POLL_INTERVAL_S = 0.50

    def __init__(
        self,
        event_bus: EventBus,
        get_tracked_pids: Callable[[], set[int]],
        firewall: FirewallController,
        get_process_name: Optional[Callable[[int], str]] = None,
    ) -> None:
        super().__init__(name="NetworkAndDnsMonitor", event_bus=event_bus)
        self._get_tracked_pids = get_tracked_pids
        self._firewall = firewall
        self._get_process_name = get_process_name

        self._lock = threading.RLock()
        self._connections: dict[str, NetworkConnInfo] = {}
        self._dns_queries: dict[str, DnsQueryInfo] = {}
        self._baseline_dns_domains: set[str] = set()
        self._ip_to_domain: dict[str, str] = {}
        self._proc_name_cache: dict[int, str] = {}
        self._ipconfig_unavailable = False
        self._net_poll_error_logged = False
        self._last_dns_poll = 0.0
        self._last_conn_dns_sync = 0.0

    def get_connections(self) -> list[NetworkConnInfo]:
        with self._lock:
            return [
                NetworkConnInfo(
                    key=c.key,
                    pid=c.pid,
                    process_name=c.process_name,
                    protocol=c.protocol,
                    local_ip=c.local_ip,
                    local_port=c.local_port,
                    remote_ip=c.remote_ip,
                    remote_port=c.remote_port,
                    domain=c.domain,
                    state=c.state,
                    first_seen_ms=c.first_seen_ms,
                    last_seen_ms=c.last_seen_ms,
                    blocked=c.blocked,
                )
                for c in self._connections.values()
            ]

    def get_dns_queries(self) -> list[DnsQueryInfo]:
        with self._lock:
            return [
                DnsQueryInfo(
                    domain=d.domain,
                    record_type=d.record_type,
                    resolved_ips=list(d.resolved_ips),
                    first_seen_ms=d.first_seen_ms,
                    pid=d.pid,
                    process_name=d.process_name,
                )
                for d in self._dns_queries.values()
            ]

    def mark_ip_blocked(self, ip: str) -> None:
        norm = _normalize_ip(ip) or ip.strip()
        if not norm:
            return
        with self._lock:
            for conn in self._connections.values():
                conn_norm = _normalize_ip(conn.remote_ip) or conn.remote_ip
                if conn_norm == norm:
                    conn.blocked = True

    def _resolve_process_name(self, pid: int) -> str:
        if self._get_process_name is not None:
            try:
                name = self._get_process_name(pid)
                if name:
                    self._proc_name_cache[pid] = name
                    return name
            except Exception:
                pass
        cached = self._proc_name_cache.get(pid)
        if cached:
            return cached
        try:
            name = psutil.Process(pid).name()
            if name:
                self._proc_name_cache[pid] = name
                return name
        except Exception:
            pass
        return f"pid:{pid}"

    def _query_ipconfig_displaydns(self) -> tuple[list[tuple[str, int]], dict[str, list[str]]]:
        if self._ipconfig_unavailable:
            return [], {}
        try:
            proc = subprocess.run(
                ["ipconfig", "/displaydns"],
                capture_output=True,
                text=True,
                encoding=_console_encoding(),
                errors="replace",
                timeout=3.0,
                creationflags=_CREATE_NO_WINDOW,
            )
        except Exception:
            return [], {}

        combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
        if _is_elevation_error(combined):
            self._ipconfig_unavailable = True
            return [], {}
        if proc.returncode != 0 and not (proc.stdout or "").strip():
            return [], {}
        return _parse_ipconfig_displaydns(proc.stdout or "")

    def _read_dns_cache(self, enrich_ips_for_new: bool = False) -> tuple[list[tuple[str, int]], dict[str, list[str]]]:
        raw_entries = win32_native.get_dns_cache_entries()
        cleaned_entries: list[tuple[str, int]] = []
        seen: set[str] = set()
        for name, wtype in raw_entries:
            dom = (name or "").strip().rstrip(".").lower()
            if dom and dom not in seen:
                seen.add(dom)
                cleaned_entries.append((dom, int(wtype)))

        if not cleaned_entries:
            return self._query_ipconfig_displaydns()

        domain_ips: dict[str, list[str]] = {}
        with self._lock:
            candidates = [
                dom
                for dom, _ in cleaned_entries
                if (
                    not enrich_ips_for_new
                    or (dom not in self._baseline_dns_domains and dom not in self._dns_queries)
                )
            ]
        # Locale-independent native cache lookup via dnsapi.DnsQuery_W(DNS_QUERY_NO_WIRE_QUERY)
        for dom in candidates[:256]:
            ips = win32_native.resolve_cached_dns_ips(dom)
            if ips:
                domain_ips[dom] = ips

        if enrich_ips_for_new and candidates and not domain_ips and not self._ipconfig_unavailable:
            _, domain_ips = self._query_ipconfig_displaydns()

        return cleaned_entries, domain_ips

    def _register_ip_mappings_locked(self, domain_ips: dict[str, list[str]]) -> None:
        for dom, ips in domain_ips.items():
            for ip_val in ips:
                norm = _normalize_ip(ip_val)
                if norm and norm not in self._ip_to_domain:
                    self._ip_to_domain[norm] = dom

    def _capture_dns_baseline(self) -> None:
        entries, domain_ips = self._read_dns_cache(enrich_ips_for_new=False)
        with self._lock:
            self._baseline_dns_domains = {dom for dom, _ in entries}
            self._register_ip_mappings_locked(domain_ips)

    def _poll_dns(self) -> None:
        entries, domain_ips = self._read_dns_cache(enrich_ips_for_new=True)
        now_ms = round(self.event_bus.elapsed_ms(), 2)
        pending_events: list[tuple[Severity, str, str, dict[str, object]]] = []

        with self._lock:
            self._register_ip_mappings_locked(domain_ips)

            for dom, wtype in entries:
                ips = list(domain_ips.get(dom, []))
                if dom in self._baseline_dns_domains:
                    continue

                existing = self._dns_queries.get(dom)
                if existing is not None:
                    if ips:
                        for ip_val in ips:
                            if ip_val not in existing.resolved_ips:
                                existing.resolved_ips.append(ip_val)
                    if not existing.record_type and wtype > 0:
                        existing.record_type = _format_dns_record_type(wtype)
                    continue

                rtype_str = _format_dns_record_type(wtype)
                query_info = DnsQueryInfo(
                    domain=dom,
                    record_type=rtype_str,
                    resolved_ips=ips,
                    first_seen_ms=now_ms,
                    pid=None,
                    process_name="",
                )
                self._dns_queries[dom] = query_info

                severity, susp_reason = _classify_dns_domain(dom)
                ip_text = f" -> {', '.join(ips)}" if ips else ""
                type_text = f" [{rtype_str}]" if rtype_str else ""
                reason_text = f" ({susp_reason})" if susp_reason else ""
                summary = f"DNS lookup: {dom}{type_text}{ip_text}{reason_text}"
                pending_events.append(
                    (
                        severity,
                        dom,
                        summary,
                        {
                            "domain": dom,
                            "record_type": rtype_str,
                            "resolved_ips": ips,
                            "suspicious": severity == Severity.HIGH,
                            "suspicious_reason": susp_reason,
                        },
                    )
                )

        for severity, dom, summary, details in pending_events:
            self.event_bus.emit(
                EventCategory.DNS,
                severity,
                "DNS_QUERY",
                summary,
                target=dom,
                details=details,
            )

    def _fetch_tracked_raw_connections(self, tracked_pids: set[int]) -> list[tuple[int, object]]:
        try:
            out: list[tuple[int, object]] = []
            for conn in psutil.net_connections(kind="inet"):
                pid = getattr(conn, "pid", None)
                if pid is not None and pid in tracked_pids:
                    out.append((int(pid), conn))
            return out
        except Exception as exc:
            per_pid_conns: list[tuple[int, object]] = []
            any_succeeded = False
            for pid in list(tracked_pids):
                try:
                    for conn in psutil.Process(pid).net_connections(kind="inet"):
                        per_pid_conns.append((int(pid), conn))
                    any_succeeded = True
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                except Exception:
                    continue
            if not any_succeeded and not self._net_poll_error_logged:
                self._net_poll_error_logged = True
                self.event_bus.emit(
                    EventCategory.SYSTEM,
                    Severity.LOW,
                    "NET_POLL_RESTRICTED",
                    f"Socket enumeration limited by OS sandbox/permissions: {exc}",
                    target="psutil.net_connections",
                )
            return per_pid_conns

    def _poll_connections(self) -> None:
        tracked_pids = self._get_tracked_pids()
        if not tracked_pids:
            return

        raw_conns = self._fetch_tracked_raw_connections(tracked_pids)
        if not raw_conns:
            return

        need_dns_refresh = False
        now_mono = time.monotonic()
        if now_mono - self._last_conn_dns_sync >= 0.15:
            with self._lock:
                for pid, raw in raw_conns:
                    if pid not in tracked_pids:
                        continue
                    r_ip, r_port = _extract_addr(getattr(raw, "raddr", None))
                    if not r_ip:
                        continue
                    proto = _conn_proto_name(getattr(raw, "type", None))
                    l_ip, l_port = _extract_addr(getattr(raw, "laddr", None))
                    key = f"{pid}:{proto}:{l_ip}:{l_port}->{r_ip}:{r_port}"
                    clean_r = _normalize_ip(r_ip) or _strip_ip_zone(r_ip)
                    if key not in self._connections and not _is_loopback_ip(clean_r) and clean_r not in self._ip_to_domain:
                        need_dns_refresh = True
                        break
        if need_dns_refresh:
            self._poll_dns()
            sync_now = time.monotonic()
            self._last_dns_poll = sync_now
            self._last_conn_dns_sync = sync_now

        now_ms = round(self.event_bus.elapsed_ms(), 2)
        pending_events: list[tuple[Severity, str, int, str, str, str, dict[str, object]]] = []

        with self._lock:
            for pid, raw in raw_conns:
                if pid not in tracked_pids:
                    continue

                proto = _conn_proto_name(getattr(raw, "type", None))

                local_ip, local_port = _extract_addr(getattr(raw, "laddr", None))
                remote_ip, remote_port = _extract_addr(getattr(raw, "raddr", None))
                state = str(getattr(raw, "status", "") or "")

                if not remote_ip and state != "LISTEN":
                    continue

                clean_remote = _normalize_ip(remote_ip) or _strip_ip_zone(remote_ip)
                key = f"{pid}:{proto}:{local_ip}:{local_port}->{remote_ip}:{remote_port}"

                existing = self._connections.get(key)
                if existing is not None:
                    existing.last_seen_ms = now_ms
                    existing.state = state
                    if clean_remote and not existing.domain:
                        dom = self._ip_to_domain.get(clean_remote, "")
                        if dom:
                            existing.domain = dom
                    if clean_remote and self._firewall.is_ip_blacklisted(clean_remote):
                        existing.blocked = True
                    continue

                proc_name = self._resolve_process_name(pid)
                domain = self._ip_to_domain.get(clean_remote, "") if clean_remote else ""
                blocked = self._firewall.is_ip_blacklisted(clean_remote) if clean_remote else False

                if domain and domain in self._dns_queries and self._dns_queries[domain].pid is None:
                    self._dns_queries[domain].pid = pid
                    self._dns_queries[domain].process_name = proc_name

                if not remote_ip:
                    suspicious_port = local_port in SUSPICIOUS_PORTS
                    raw_public_no_dns = False
                    severity = Severity.HIGH if suspicious_port else Severity.LOW
                    action = "NET_LISTEN"
                    target = f"{local_ip}:{local_port}"
                    flags = ["SUSPICIOUS PORT"] if suspicious_port else []
                    flag_suffix = f" [{' '.join(flags)}]" if flags else ""
                    summary = f"{proc_name} ({pid}) {proto} listening on {target}{flag_suffix}"
                else:
                    is_loopback = _is_loopback_ip(clean_remote)
                    is_public = _is_public_ip(clean_remote)
                    raw_public_no_dns = is_public and not domain
                    suspicious_port = remote_port in SUSPICIOUS_PORTS or local_port in SUSPICIOUS_PORTS

                    if blocked or raw_public_no_dns or suspicious_port:
                        severity = Severity.HIGH
                    elif is_loopback:
                        severity = Severity.GOOD
                    else:
                        severity = Severity.MEDIUM

                    action = "NET_BLOCKED_CONN" if blocked else "NET_CONNECT"
                    target = f"{remote_ip}:{remote_port}"
                    endpoint_label = f"{domain} ({target})" if domain else target
                    tags: list[str] = []
                    if blocked:
                        tags.append("BLACKLISTED")
                    if raw_public_no_dns:
                        tags.append("RAW IP - NO DNS")
                    if suspicious_port:
                        tags.append("SUSPICIOUS PORT")
                    tag_text = f" [{', '.join(tags)}]" if tags else ""
                    state_text = f" ({state})" if state and state != "NONE" else ""
                    summary = (
                        f"{proc_name} ({pid}) {proto} {local_ip}:{local_port} -> "
                        f"{endpoint_label}{state_text}{tag_text}"
                    )

                conn_info = NetworkConnInfo(
                    key=key,
                    pid=pid,
                    process_name=proc_name,
                    protocol=proto,
                    local_ip=local_ip,
                    local_port=local_port,
                    remote_ip=remote_ip,
                    remote_port=remote_port,
                    domain=domain,
                    state=state,
                    first_seen_ms=now_ms,
                    last_seen_ms=now_ms,
                    blocked=blocked,
                )
                self._connections[key] = conn_info

                pending_events.append(
                    (
                        severity,
                        action,
                        pid,
                        proc_name,
                        target,
                        summary,
                        {
                            "key": key,
                            "protocol": proto,
                            "local_ip": local_ip,
                            "local_port": local_port,
                            "remote_ip": remote_ip,
                            "remote_port": remote_port,
                            "domain": domain,
                            "state": state,
                            "blocked": blocked,
                            "raw_public_ip": raw_public_no_dns,
                            "suspicious_port": suspicious_port,
                        },
                    )
                )

        for severity, action, pid, proc_name, target, summary, details in pending_events:
            self.event_bus.emit(
                EventCategory.NETWORK,
                severity,
                action,
                summary,
                pid=pid,
                process_name=proc_name,
                target=target,
                details=details,
            )

    def _run_loop(self) -> None:
        self._capture_dns_baseline()
        self._last_dns_poll = time.monotonic()
        self._ready_event.set()

        while not self._stop_event.is_set():
            now = time.monotonic()
            if now - self._last_dns_poll >= self.DNS_POLL_INTERVAL_S:
                self._poll_dns()
                self._last_dns_poll = now
            self._poll_connections()
            self._stop_event.wait(timeout=self.CONN_POLL_INTERVAL_S)
