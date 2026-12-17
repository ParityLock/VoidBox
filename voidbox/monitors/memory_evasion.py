"""Memory string dumping, evasion heuristics, and Windows Event Log tailing for VoidBox."""

from __future__ import annotations

import os
import re
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Optional

import psutil

from voidbox.core.event_bus import EventBus
from voidbox.core.models import (
    EventCategory,
    MemoryDumpResult,
    ProcessInfo,
    Severity,
)
from voidbox.core.wevt_native import WevtPullSubscription
from voidbox.core.win32_native import (
    close_handle,
    create_event,
    read_process_memory_regions,
    set_event,
    wait_for_multiple_objects,
)
from voidbox.monitors.base import BaseMonitor

ASCII_STR_RE = re.compile(rb"[\x20-\x7E]{6,}")
UTF16LE_STR_RE = re.compile(rb"(?:[\x20-\x7E]\x00){6,}")

URL_RE = re.compile(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+", re.IGNORECASE)
IPV4_RE = re.compile(
    r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![\d.])"
)
VERSION_PREFIX_RE = re.compile(
    r"(?:version|ver|build|assembly|fileversion|productversion)\s*[:=\"'\s]*$|(?<![a-z0-9])v$",
    re.IGNORECASE,
)

WEBHOOK_PATTERNS = (
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "api.telegram.org/bot",
    "hooks.slack.com/services",
    "webhook.office.com",
    "outlook.office.com/webhook",
    "webhook.site/",
)
WEBHOOK_URL_RE = re.compile(r"/webhooks?(?:/|$)", re.IGNORECASE)

BOILERPLATE_URL_SUBSTRINGS = (
    "www.w3.org/",
    "schemas.microsoft.com/",
    "schemas.xmlsoap.org/",
    "crl.microsoft.com/",
    "ocsp.",
    "ns.adobe.com/",
    "purl.org/",
    "aka.ms/vs/",
    "go.microsoft.com/fwlink",
)

COMMAND_KEYWORDS = (
    "powershell",
    "cmd.exe",
    "-encodedcommand",
    "frombase64string",
    "mshta",
    "certutil",
    "bitsadmin",
    "reg add",
    "schtasks",
    "vssadmin",
    "bcdedit",
    "netsh",
    "taskkill",
)

REGISTRY_KEYWORDS = (
    "hkey_",
    "hkcu\\",
    "hklm\\",
    "currentversion\\run",
    "disabletaskmgr",
    "disableregistrytools",
    "disablecmd",
)

FILE_PATH_KEYWORDS = (
    "c:\\users\\",
    "\\appdata\\",
    "\\temp\\",
    "\\startup\\",
)

SUSPICIOUS_APIS = (
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "NtSuspendProcess",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "CryptUnprotectData",
    "MiniDumpWriteDump",
)
SUSPICIOUS_API_RE = re.compile(
    r"(?<![A-Za-z0-9])(" + "|".join(re.escape(api) for api in SUSPICIOUS_APIS) + r")(?![A-Za-z0-9])",
    re.IGNORECASE,
)
SUSPICIOUS_API_CANONICAL = {api.lower(): api for api in SUSPICIOUS_APIS}

EVASION_INDICATORS = (
    "VBoxService",
    "VBoxGuest",
    "vmtoolsd",
    "VMware",
    "SbieDll",
    "QEMU",
    "Sandboxie",
    "Wireshark",
    "x64dbg",
    "ProcessHacker",
)
_LONG_EVASION = [item for item in EVASION_INDICATORS if item != "QEMU"]
LONG_EVASION_RE = re.compile(
    "(" + "|".join(re.escape(item) for item in _LONG_EVASION) + ")",
    re.IGNORECASE,
)
QEMU_BOUNDED_RE = re.compile(r"(?<![A-Za-z0-9])qemu(?![A-Za-z0-9])", re.IGNORECASE)
EVASION_CANONICAL = {item.lower(): item for item in EVASION_INDICATORS}

SLEEP_STALLING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("timeout /t", re.compile(r"\btimeout(?:\.exe)?\s+/t\b", re.IGNORECASE)),
    ("ping -n", re.compile(r"\bping(?:\.exe)?\b[^\r\n]*\s-n\b", re.IGNORECASE)),
    ("Start-Sleep", re.compile(r"\bstart-sleep\b", re.IGNORECASE)),
)

VM_RECON_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("wmic computersystem", re.compile(r"\bwmic(?:\.exe)?\b[^\r\n]*\bcomputersystem\b", re.IGNORECASE)),
    ("wmic bios", re.compile(r"\bwmic(?:\.exe)?\b[^\r\n]*\bbios\b", re.IGNORECASE)),
    ("systeminfo", re.compile(r"\bsysteminfo(?:\.exe)?\b", re.IGNORECASE)),
    ("reg query VM artifact", re.compile(r"\breg(?:\.exe)?\b[^\r\n]*\bquery\b[^\r\n]*(?:vbox|vmware|qemu)", re.IGNORECASE)),
    ("whoami /all", re.compile(r"\bwhoami(?:\.exe)?\b[^\r\n]*/all\b", re.IGNORECASE)),
)

EVENT_LOG_CHANNELS: tuple[tuple[str, set[int]], ...] = (
    ("Microsoft-Windows-PowerShell/Operational", {4104}),
    ("Microsoft-Windows-Sysmon/Operational", {1, 3, 11, 12, 13, 22}),
    ("Microsoft-Windows-Windows Defender/Operational", {1116, 1117}),
    ("Microsoft-Windows-DNS-Client/Operational", {3008}),
)

PS_SUSPICIOUS_KEYWORDS = (
    "frombase64string",
    "invoke-expression",
    "downloadstring",
    "downloadfile",
    "net.webclient",
    "virtualalloc",
    "reflection.assembly",
    "encodedcommand",
    "start-bitstransfer",
    "amsiutils",
)

MAX_ITEMS_PER_CATEGORY = 60
INTERMEDIATE_URL_CAP = 300
MAX_SNIPPET_LEN = 240
DORMANCY_THRESHOLD_SECONDS = 8.0
DORMANCY_CPU_LOW_PERCENT = 1.0
DORMANCY_CPU_SPIKE_PERCENT = 5.0


def _clip_around_match(text: str, keyword: str, max_len: int = MAX_SNIPPET_LEN) -> str:
    """Return a clean bounded snippet containing keyword."""
    cleaned = text.strip()
    if len(cleaned) <= max_len:
        return cleaned
    if ";" in cleaned:
        for seg in cleaned.split(";"):
            if keyword in seg.lower():
                seg_clean = seg.strip()
                if len(seg_clean) <= max_len:
                    return seg_clean
                cleaned = seg_clean
                break
    idx = cleaned.lower().find(keyword)
    if idx < 0:
        return cleaned[:max_len]
    start = max(0, idx - 40)
    end = min(len(cleaned), start + max_len)
    return cleaned[start:end].strip()


def _is_valid_non_trivial_ip(ip_str: str, full_text: str, match_start: int) -> bool:
    """Filter out loopback, unspecified, broadcast, multicast, and obvious version numbers."""
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    a, b, c, d = (int(p) for p in parts)

    if a == 0 or a == 127 or a >= 224:
        return False
    if c == 0 and d == 0:
        return False
    if a == 169 and b == 254:
        return False

    prefix = full_text[max(0, match_start - 32) : match_start]
    if VERSION_PREFIX_RE.search(prefix):
        return False
    return True


def _local_tag(tag: str) -> str:
    """Strip XML namespace prefix from an ElementTree tag."""
    return tag.rsplit("}", 1)[-1]


def _extract_event_fields(event_elem: ET.Element) -> dict[str, Any]:
    """Parse System and EventData/UserData fields from a single Event XML element."""
    info: dict[str, Any] = {
        "event_id": None,
        "record_id": "",
        "time_created": "",
        "exec_pid": None,
        "provider": "",
        "data": {},
    }
    data_map: dict[str, str] = {}

    for child in event_elem:
        lname = _local_tag(child.tag)
        if lname == "System":
            for sys_child in child:
                slname = _local_tag(sys_child.tag)
                if slname == "EventID" and sys_child.text:
                    try:
                        info["event_id"] = int(sys_child.text.strip())
                    except ValueError:
                        pass
                elif slname == "EventRecordID" and sys_child.text:
                    info["record_id"] = sys_child.text.strip()
                elif slname == "TimeCreated":
                    info["time_created"] = sys_child.attrib.get("SystemTime", "")
                elif slname == "Provider":
                    info["provider"] = sys_child.attrib.get("Name", "")
                elif slname == "Execution":
                    pid_attr = sys_child.attrib.get("ProcessID")
                    if pid_attr and pid_attr.isdigit():
                        info["exec_pid"] = int(pid_attr)
        elif lname in ("EventData", "UserData"):
            unnamed_idx = 0
            for item in child.iter():
                if item is child:
                    continue
                ilname = _local_tag(item.tag)
                val = (item.text or "").strip()
                if not val:
                    continue
                if ilname == "Data":
                    key = item.attrib.get("Name")
                    if not key:
                        key = f"arg_{unnamed_idx}"
                        unnamed_idx += 1
                    data_map[key] = val
                elif ilname not in ("EventData", "UserData"):
                    data_map[ilname] = val

    info["data"] = data_map
    return info


class MemoryStringsDumper:
    """Reads readable committed process memory and classifies forensic string artifacts."""

    def __init__(self, max_items_per_category: int = MAX_ITEMS_PER_CATEGORY) -> None:
        self.max_items_per_category = max(1, int(max_items_per_category))

    def dump_process(
        self,
        pid: int,
        process_name: str = "",
        elapsed_ms: float = 0.0,
    ) -> MemoryDumpResult:
        """Scan readable memory pages of a process and return classified indicators."""
        resolved_name = process_name
        if not resolved_name and pid > 0:
            try:
                resolved_name = psutil.Process(pid).name()
            except Exception:
                resolved_name = ""

        result = MemoryDumpResult(
            pid=pid,
            process_name=resolved_name,
            elapsed_ms=round(elapsed_ms, 2),
        )
        if pid <= 0:
            result.error = "Invalid PID"
            return result

        try:
            total_read, chunks = read_process_memory_regions(pid)
        except Exception as exc:
            result.error = str(exc)
            return result

        result.bytes_scanned = total_read
        self._extract_and_classify(chunks, result)
        return result

    def dump_all(
        self,
        processes: list[ProcessInfo],
        elapsed_ms: float = 0.0,
    ) -> list[MemoryDumpResult]:
        """Dump memory strings for all running or frozen processes with valid PIDs."""
        results: list[MemoryDumpResult] = []
        seen_pids: set[int] = set()
        for proc in processes:
            if proc.pid <= 0 or proc.pid in seen_pids:
                continue
            status_lower = (proc.status or "").strip().lower()
            if status_lower in ("exited", "terminated", "dead") or proc.exited_ms is not None:
                continue
            seen_pids.add(proc.pid)
            results.append(self.dump_process(proc.pid, proc.name, elapsed_ms=elapsed_ms))
        return results

    def _extract_and_classify(self, chunks: list[bytes], result: MemoryDumpResult) -> None:
        cap = self.max_items_per_category

        priority_urls: list[str] = []
        boilerplate_urls: list[str] = []
        seen_urls: set[str] = set()

        ips: list[str] = []
        seen_ips: set[str] = set()

        webhooks: list[str] = []
        seen_webhooks: set[str] = set()

        commands: list[str] = []
        seen_commands: set[str] = set()

        registry_paths: list[str] = []
        seen_registry: set[str] = set()

        file_paths: list[str] = []
        seen_files: set[str] = set()

        suspicious_apis: list[str] = []
        seen_apis: set[str] = set()

        evasion_strings: list[str] = []
        seen_evasion: set[str] = set()

        for chunk in chunks:
            if not chunk:
                continue
            for raw_match in ASCII_STR_RE.finditer(chunk):
                text = raw_match.group().decode("ascii", errors="ignore").strip()
                if len(text) >= 6:
                    self._classify_string(
                        text,
                        cap,
                        priority_urls,
                        boilerplate_urls,
                        seen_urls,
                        ips,
                        seen_ips,
                        webhooks,
                        seen_webhooks,
                        commands,
                        seen_commands,
                        registry_paths,
                        seen_registry,
                        file_paths,
                        seen_files,
                        suspicious_apis,
                        seen_apis,
                        evasion_strings,
                        seen_evasion,
                    )

            for raw_match in UTF16LE_STR_RE.finditer(chunk):
                text = raw_match.group().decode("utf-16-le", errors="ignore").strip()
                if len(text) >= 6:
                    self._classify_string(
                        text,
                        cap,
                        priority_urls,
                        boilerplate_urls,
                        seen_urls,
                        ips,
                        seen_ips,
                        webhooks,
                        seen_webhooks,
                        commands,
                        seen_commands,
                        registry_paths,
                        seen_registry,
                        file_paths,
                        seen_files,
                        suspicious_apis,
                        seen_apis,
                        evasion_strings,
                        seen_evasion,
                    )

        merged_urls = priority_urls + boilerplate_urls
        result.urls = merged_urls[:cap]
        result.ips = ips[:cap]
        result.webhooks = webhooks[:cap]
        result.commands = commands[:cap]
        result.registry_paths = registry_paths[:cap]
        result.file_paths = file_paths[:cap]
        result.suspicious_apis = suspicious_apis[:cap]
        result.evasion_strings = evasion_strings[:cap]

    @staticmethod
    def _classify_string(
        text: str,
        cap: int,
        priority_urls: list[str],
        boilerplate_urls: list[str],
        seen_urls: set[str],
        ips: list[str],
        seen_ips: set[str],
        webhooks: list[str],
        seen_webhooks: set[str],
        commands: list[str],
        seen_commands: set[str],
        registry_paths: list[str],
        seen_registry: set[str],
        file_paths: list[str],
        seen_files: set[str],
        suspicious_apis: list[str],
        seen_apis: set[str],
        evasion_strings: list[str],
        seen_evasion: set[str],
    ) -> None:
        lower = text.lower()

        if "http://" in lower or "https://" in lower:
            for m in URL_RE.finditer(text):
                url = m.group().rstrip(".,;:'\")]}")
                if len(url) < 10:
                    continue
                url_lower = url.lower()
                is_webhook = any(pat in url_lower for pat in WEBHOOK_PATTERNS) or bool(
                    WEBHOOK_URL_RE.search(url_lower)
                )
                if is_webhook and len(webhooks) < cap and url not in seen_webhooks:
                    seen_webhooks.add(url)
                    webhooks.append(url)
                if url not in seen_urls and len(seen_urls) < INTERMEDIATE_URL_CAP:
                    seen_urls.add(url)
                    if any(bp in url_lower for bp in BOILERPLATE_URL_SUBSTRINGS):
                        boilerplate_urls.append(url)
                    elif len(priority_urls) < cap:
                        priority_urls.append(url)

        if len(webhooks) < cap and any(pat in lower for pat in WEBHOOK_PATTERNS):
            snippet = _clip_around_match(text, "webhook")
            if snippet not in seen_webhooks and not any(snippet in w for w in seen_webhooks):
                seen_webhooks.add(snippet)
                webhooks.append(snippet)

        if len(ips) < cap and "." in text:
            for m in IPV4_RE.finditer(text):
                ip_val = m.group(1)
                if ip_val not in seen_ips and _is_valid_non_trivial_ip(ip_val, text, m.start(1)):
                    seen_ips.add(ip_val)
                    ips.append(ip_val)
                    if len(ips) >= cap:
                        break

        if len(commands) < cap:
            for kw in COMMAND_KEYWORDS:
                if kw in lower:
                    snippet = _clip_around_match(text, kw)
                    if snippet not in seen_commands:
                        seen_commands.add(snippet)
                        commands.append(snippet)
                    break

        if len(registry_paths) < cap:
            for kw in REGISTRY_KEYWORDS:
                if kw in lower:
                    snippet = _clip_around_match(text, kw)
                    if snippet not in seen_registry:
                        seen_registry.add(snippet)
                        registry_paths.append(snippet)
                    break

        if len(file_paths) < cap:
            for kw in FILE_PATH_KEYWORDS:
                if kw in lower:
                    snippet = _clip_around_match(text, kw)
                    if snippet not in seen_files:
                        seen_files.add(snippet)
                        file_paths.append(snippet)
                    break

        if len(suspicious_apis) < cap:
            for m in SUSPICIOUS_API_RE.finditer(text):
                canonical = SUSPICIOUS_API_CANONICAL.get(m.group(1).lower())
                if canonical and canonical not in seen_apis:
                    seen_apis.add(canonical)
                    suspicious_apis.append(canonical)

        if len(evasion_strings) < cap:
            for m in LONG_EVASION_RE.finditer(text):
                canonical = EVASION_CANONICAL.get(m.group(1).lower())
                if canonical and canonical not in seen_evasion:
                    seen_evasion.add(canonical)
                    evasion_strings.append(canonical)
            if "QEMU" in text or QEMU_BOUNDED_RE.search(text):
                if "QEMU" not in seen_evasion:
                    seen_evasion.add("QEMU")
                    evasion_strings.append("QEMU")


@dataclass
class _DormancyTracker:
    low_cpu_since: Optional[float] = None
    known_children: set[int] = field(default_factory=set)
    initialized: bool = False
    reported_episode: bool = False


class EvasionAndEventLogMonitor(BaseMonitor):
    """Detects sleep stalling, VM recon, dormancy wakeups, and Windows Event Log indicators."""

    def __init__(
        self,
        event_bus: EventBus,
        get_processes: Callable[[], list[ProcessInfo]],
        poll_interval: float = 1.5,
    ) -> None:
        super().__init__("EvasionAndEventLog", event_bus)
        self._get_processes = get_processes
        self._poll_interval = max(0.25, float(poll_interval))
        self._session_start_utc: str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._seen_evasion_keys: set[tuple[Any, ...]] = set()
        self._dormancy: dict[int, _DormancyTracker] = {}
        self._unavailable_channels: set[str] = set()
        self._wevtutil_missing = False
        self._seen_record_ids: set[tuple[str, str]] = set()
        self._seen_record_order: deque[tuple[str, str]] = deque()
        self._stop_ev_lock = threading.Lock()
        self._win_stop_event: int = 0

    def _on_stop_signal(self) -> None:
        with self._stop_ev_lock:
            ev = self._win_stop_event
        if ev:
            try:
                set_event(ev)
            except Exception:
                pass

    def inspect_memory_for_evasion(self, dump: MemoryDumpResult) -> None:
        """Emit a HIGH EVASION event if a memory dump contains evasion artifacts."""
        if not dump.evasion_strings:
            return
        preview = ", ".join(dump.evasion_strings[:8])
        proc_label = dump.process_name or f"PID {dump.pid}"
        self.event_bus.emit(
            EventCategory.EVASION,
            Severity.HIGH,
            "MEM_EVASION_ARTIFACTS",
            f"Memory of {proc_label} contains evasion artifacts: {preview}",
            pid=dump.pid,
            process_name=dump.process_name,
            target=preview,
            details={"evasion_strings": list(dump.evasion_strings)},
        )

    def _run_loop(self) -> None:
        self._session_start_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Open native real-time Win32 Event Log pull subscriptions (zero wevtutil subprocesses!)
        wevt_subs: list[tuple[WevtPullSubscription, set[int]]] = []
        subscribed_channels: set[str] = set()
        for ch_name, t_ids in EVENT_LOG_CHANNELS:
            id_expr = " or ".join(f"EventID={eid}" for eid in sorted(t_ids))
            sub = WevtPullSubscription(ch_name, f"*[System[({id_expr})]]")
            if sub.open():
                wevt_subs.append((sub, t_ids))
                subscribed_channels.add(ch_name)

        try:
            self._win_stop_event = create_event(manual_reset=True, initial_state=False)
        except Exception:
            self._win_stop_event = 0

        self._ready_event.set()
        wait_handles = [h for h in [self._win_stop_event] + [s.signal_handle for s, _ in wevt_subs] if h]
        timeout_ms = max(100, int(self._poll_interval * 1000))

        try:
            while not self._stop_event.is_set():
                self._check_processes()
                if self._stop_event.is_set():
                    break
                for sub, t_ids in wevt_subs:
                    for xml_str in sub.drain_xml_events(max_events=24):
                        self._ingest_raw_event_xml(sub.channel, t_ids, xml_str)
                # Only fall back to wevtutil if a channel could not open a native subscription
                if len(subscribed_channels) < len(EVENT_LOG_CHANNELS):
                    self._poll_event_logs(skip_channels=subscribed_channels)

                if wait_handles:
                    wait_for_multiple_objects(wait_handles, timeout_ms=timeout_ms)
                elif self._stop_event.wait(timeout=self._poll_interval):
                    break
        finally:
            for sub, _ in wevt_subs:
                sub.close()
            with self._stop_ev_lock:
                ev = self._win_stop_event
                self._win_stop_event = 0
            if ev:
                close_handle(ev)

    def _check_processes(self) -> None:
        try:
            procs = list(self._get_processes())
        except Exception:
            return

        now = time.monotonic()
        children_by_ppid: dict[int, set[int]] = {}
        for p in procs:
            if p.ppid > 0 and p.pid > 0:
                children_by_ppid.setdefault(p.ppid, set()).add(p.pid)

        for p in procs:
            if self._stop_event.is_set():
                return
            cmdline = (p.cmdline or "").strip()
            if cmdline:
                self._check_cmdline_evasion(p, cmdline)
            self._check_dormancy_wakeup(p, children_by_ppid.get(p.pid, set()), now)

    def _check_cmdline_evasion(self, proc: ProcessInfo, cmdline: str) -> None:
        for label, pattern in SLEEP_STALLING_PATTERNS:
            if pattern.search(cmdline):
                key = ("SLEEP_STALLING", proc.pid, label)
                if key not in self._seen_evasion_keys:
                    self._seen_evasion_keys.add(key)
                    self.event_bus.emit(
                        EventCategory.EVASION,
                        Severity.MEDIUM,
                        "SLEEP_STALLING",
                        f"Sleep stalling detected in {proc.name or proc.pid} ({label}): {cmdline[:180]}",
                        pid=proc.pid,
                        process_name=proc.name,
                        target=label,
                        details={"pattern": label, "cmdline": cmdline},
                    )
                break

        for label, pattern in VM_RECON_PATTERNS:
            if pattern.search(cmdline):
                key = ("VM_RECON", proc.pid, label)
                if key not in self._seen_evasion_keys:
                    self._seen_evasion_keys.add(key)
                    self.event_bus.emit(
                        EventCategory.EVASION,
                        Severity.HIGH,
                        "VM_RECON",
                        f"VM/sandbox recon command in {proc.name or proc.pid} ({label}): {cmdline[:180]}",
                        pid=proc.pid,
                        process_name=proc.name,
                        target=label,
                        details={"pattern": label, "cmdline": cmdline},
                    )
                break

    def _check_dormancy_wakeup(
        self,
        proc: ProcessInfo,
        current_children: set[int],
        now: float,
    ) -> None:
        tracker = self._dormancy.setdefault(proc.pid, _DormancyTracker())
        if not tracker.initialized:
            tracker.known_children.update(current_children)
            tracker.initialized = True

        new_children = current_children - tracker.known_children
        if new_children:
            tracker.known_children.update(new_children)

        is_running = (proc.status or "").strip().lower() == "running" and proc.exited_ms is None
        if not is_running:
            tracker.low_cpu_since = None
            tracker.reported_episode = False
            return

        if proc.cpu_percent < DORMANCY_CPU_LOW_PERCENT:
            if tracker.low_cpu_since is None:
                tracker.low_cpu_since = now
                tracker.reported_episode = False
            elif not tracker.reported_episode and new_children:
                dormant_s = now - tracker.low_cpu_since
                if dormant_s > DORMANCY_THRESHOLD_SECONDS:
                    self._emit_dormancy_wakeup(proc, dormant_s, f"spawned child PID(s) {sorted(new_children)}")
                    tracker.reported_episode = True
                    tracker.low_cpu_since = None
            return

        # CPU rose above 1%
        if tracker.low_cpu_since is not None and not tracker.reported_episode:
            dormant_s = now - tracker.low_cpu_since
            if dormant_s > DORMANCY_THRESHOLD_SECONDS and (
                proc.cpu_percent >= DORMANCY_CPU_SPIKE_PERCENT or new_children
            ):
                trigger = (
                    f"CPU spike to {proc.cpu_percent:.1f}%"
                    if proc.cpu_percent >= DORMANCY_CPU_SPIKE_PERCENT
                    else f"spawned child PID(s) {sorted(new_children)}"
                )
                self._emit_dormancy_wakeup(proc, dormant_s, trigger)
                tracker.reported_episode = True
        tracker.low_cpu_since = None

    def _emit_dormancy_wakeup(self, proc: ProcessInfo, dormant_seconds: float, trigger: str) -> None:
        self.event_bus.emit(
            EventCategory.EVASION,
            Severity.MEDIUM,
            "DORMANCY_WAKEUP",
            f"Process {proc.name or proc.pid} woke up after {dormant_seconds:.1f}s low-CPU dormancy ({trigger})",
            pid=proc.pid,
            process_name=proc.name,
            target=proc.name or str(proc.pid),
            details={
                "dormant_seconds": round(dormant_seconds, 2),
                "cpu_percent": round(proc.cpu_percent, 2),
                "trigger": trigger,
            },
        )

    def _ingest_raw_event_xml(self, channel: str, target_ids: set[int], raw_xml: str) -> None:
        clean = re.sub(r"<\?xml[^>]*\?>", "", raw_xml).strip()
        if not clean:
            return
        try:
            ev_elem = ET.fromstring(clean)
        except ET.ParseError:
            return
        parsed = _extract_event_fields(ev_elem)
        event_id = parsed["event_id"]
        if event_id is None or event_id not in target_ids:
            return
        record_id = parsed["record_id"] or f"{parsed['time_created']}:{event_id}:{hash(clean)}"
        dedup_key = (channel, record_id)
        if dedup_key in self._seen_record_ids:
            return
        self._remember_record_key(dedup_key)
        self._emit_event_log_record(channel, event_id, parsed)

    def _poll_event_logs(self, skip_channels: Optional[set[str]] = None) -> None:
        if self._wevtutil_missing:
            return
        for channel, target_ids in EVENT_LOG_CHANNELS:
            if self._stop_event.is_set():
                return
            if (skip_channels and channel in skip_channels) or channel in self._unavailable_channels:
                continue
            self._query_channel(channel, target_ids)

    def _query_channel(self, channel: str, target_ids: set[int]) -> None:
        if len(target_ids) == 1:
            id_expr = f"EventID={next(iter(target_ids))}"
        else:
            id_expr = " or ".join(f"EventID={eid}" for eid in sorted(target_ids))
        xpath = f"*[System[({id_expr}) and TimeCreated[@SystemTime>='{self._session_start_utc}']]]"

        cmd = [
            "wevtutil",
            "qe",
            channel,
            f"/q:{xpath}",
            "/f:xml",
            "/c:20",
            "/rd:true",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2.5,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except FileNotFoundError:
            self._wevtutil_missing = True
            return
        except (subprocess.TimeoutExpired, OSError):
            return

        if proc.returncode != 0:
            self._unavailable_channels.add(channel)
            return

        raw_xml = (proc.stdout or "").strip()
        if not raw_xml:
            return

        clean_xml = re.sub(r"<\?xml[^>]*\?>", "", raw_xml)
        wrapped = f"<Events>{clean_xml}</Events>"
        try:
            root = ET.fromstring(wrapped)
        except ET.ParseError:
            return

        events = list(root)
        for ev_elem in reversed(events):
            if self._stop_event.is_set():
                return
            parsed = _extract_event_fields(ev_elem)
            event_id = parsed["event_id"]
            if event_id is None or event_id not in target_ids:
                continue

            record_id = parsed["record_id"] or (
                f"{parsed['time_created']}:{event_id}:{hash(ET.tostring(ev_elem, encoding='unicode'))}"
            )
            dedup_key = (channel, record_id)
            if dedup_key in self._seen_record_ids:
                continue
            self._remember_record_key(dedup_key)

            self._emit_event_log_record(channel, event_id, parsed)

    def _remember_record_key(self, key: tuple[str, str]) -> None:
        self._seen_record_ids.add(key)
        self._seen_record_order.append(key)
        if len(self._seen_record_order) > 10000:
            old = self._seen_record_order.popleft()
            self._seen_record_ids.discard(old)

    def _emit_event_log_record(self, channel: str, event_id: int, parsed: dict[str, Any]) -> None:
        data: dict[str, str] = parsed["data"]
        pid: Optional[int] = None
        pid_str = data.get("ProcessId", "")
        if pid_str.isdigit():
            pid = int(pid_str)
        elif parsed["exec_pid"] is not None:
            pid = parsed["exec_pid"]

        image = data.get("Image") or data.get("Process Name") or ""
        process_name = os.path.basename(image) if image else ""

        action, severity, target, summary = self._format_event_log_message(
            channel, event_id, data, process_name
        )
        details: dict[str, Any] = {
            "channel": channel,
            "event_id": event_id,
            "record_id": parsed["record_id"],
            "time_created": parsed["time_created"],
        }
        for key in (
            "CommandLine",
            "ScriptBlockText",
            "Image",
            "TargetFilename",
            "TargetObject",
            "DestinationIp",
            "DestinationPort",
            "DestinationHostname",
            "QueryName",
            "QueryResults",
            "Threat Name",
            "Path",
        ):
            if key in data:
                details[key] = data[key]
        if "CommandLine" in data:
            details["command"] = data["CommandLine"]
        if "ScriptBlockText" in data:
            details["script_block"] = data["ScriptBlockText"]

        self.event_bus.emit(
            EventCategory.ETW,
            severity,
            action,
            summary,
            pid=pid,
            process_name=process_name,
            target=target,
            details=details,
        )

    @staticmethod
    def _format_event_log_message(
        channel: str,
        event_id: int,
        data: dict[str, str],
        process_name: str,
    ) -> tuple[str, Severity, str, str]:
        if "PowerShell" in channel and event_id == 4104:
            script_text = data.get("ScriptBlockText", "")
            path = data.get("Path", "")
            lower_script = script_text.lower()
            sev = Severity.HIGH if any(k in lower_script for k in PS_SUSPICIOUS_KEYWORDS) else Severity.MEDIUM
            snippet = script_text.replace("\r", " ").replace("\n", " ").strip()[:200]
            target = path or "ScriptBlock"
            summary = f"PowerShell 4104 ScriptBlock: {snippet or '(empty)'}"
            return "PS_SCRIPT_BLOCK", sev, target, summary

        if "Windows Defender" in channel:
            threat = data.get("Threat Name", "UnknownThreat")
            path = data.get("Path", "")
            if event_id == 1116:
                return (
                    "DEFENDER_DETECTION",
                    Severity.CRITICAL,
                    path or threat,
                    f"Windows Defender detected {threat} ({path or 'unknown path'})",
                )
            action_name = data.get("Action Name", "action")
            return (
                "DEFENDER_ACTION",
                Severity.HIGH,
                path or threat,
                f"Windows Defender {action_name} for {threat} ({path or 'unknown path'})",
            )

        if "DNS-Client" in channel and event_id == 3008:
            qname = data.get("QueryName", "")
            qres = data.get("QueryResults", "")
            return (
                "DNS_CLIENT_QUERY",
                Severity.INFO,
                qname,
                f"DNS Client query {qname} -> {qres or 'no result'}",
            )

        # Sysmon/Operational
        if event_id == 1:
            cmd = data.get("CommandLine", data.get("Image", ""))
            return (
                "SYSMON_PROCESS_CREATE",
                Severity.INFO,
                data.get("Image", ""),
                f"Sysmon process create {process_name or data.get('Image', '')}: {cmd[:180]}",
            )
        if event_id == 3:
            dst = f"{data.get('DestinationIp', '')}:{data.get('DestinationPort', '')}"
            host = data.get("DestinationHostname", "")
            target = f"{host} ({dst})" if host else dst
            return (
                "SYSMON_NETWORK_CONNECT",
                Severity.LOW,
                target,
                f"Sysmon network connect from {process_name or 'process'} to {target}",
            )
        if event_id == 11:
            target = data.get("TargetFilename", "")
            return (
                "SYSMON_FILE_CREATE",
                Severity.LOW,
                target,
                f"Sysmon file create by {process_name or 'process'}: {target}",
            )
        if event_id in (12, 13):
            target = data.get("TargetObject", "")
            val = data.get("Details", "")
            action = "SYSMON_REGISTRY_EVENT" if event_id == 12 else "SYSMON_REGISTRY_SET"
            extra = f" = {val[:120]}" if val else ""
            return (
                action,
                Severity.MEDIUM,
                target,
                f"Sysmon registry ({data.get('EventType', event_id)}): {target}{extra}",
            )
        if event_id == 22:
            qname = data.get("QueryName", "")
            qres = data.get("QueryResults", "")
            return (
                "SYSMON_DNS_QUERY",
                Severity.LOW,
                qname,
                f"Sysmon DNS query {qname} -> {qres or 'no result'}",
            )

        return (
            f"EVENTLOG_{event_id}",
            Severity.INFO,
            channel,
            f"Event Log {channel} ID {event_id}",
        )
