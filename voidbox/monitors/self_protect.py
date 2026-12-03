"""Self-protection tamper watchdog and Windows policy remediation for VoidBox."""

from __future__ import annotations

import re
import threading
import winreg
from typing import Any, Callable, Optional

from voidbox.core.event_bus import EventBus
from voidbox.core.models import EventCategory, Severity, TelemetryEvent
from voidbox.core.paths import get_own_process_name, get_own_process_pids
from voidbox.monitors.base import BaseMonitor

REMEDIATION_POLICIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
        ("DisableTaskMgr", "DisableRegistryTools", "DisableLockWorkstation"),
    ),
    (
        r"Software\Policies\Microsoft\Windows\System",
        ("DisableCMD",),
    ),
)

WATCHDOG_POLL_POLICIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
        ("DisableTaskMgr", "DisableRegistryTools"),
    ),
    (
        r"Software\Policies\Microsoft\Windows\System",
        ("DisableCMD",),
    ),
)

TAMPER_POLICY_NAMES = ("DisableTaskMgr", "DisableRegistryTools", "DisableCMD")
TAMPER_POLICY_LOWER = {name.lower(): name for name in TAMPER_POLICY_NAMES}

_ASSIGNED_VALUE_RE = re.compile(
    r"(?:=|->|\bto\b|\bvalue\s*[:=]?)\s*(0x[0-9a-f]+|\d+)",
    re.IGNORECASE,
)

_KILLER_CMD_RE = re.compile(
    r"\b(?:taskkill(?:\.exe)?|tskill(?:\.exe)?|ntsd(?:\.exe)?|stop-process|pskill(?:64)?(?:\.exe)?)\b"
    r"|\bwmic(?:\.exe)?\b[^\r\n]*\bdelete\b",
    re.IGNORECASE,
)

_PROTECTED_TOOL_RE = re.compile(
    r"\b(?:taskmgr(?:\.exe)?|voidbox(?:\.exe)?)\b",
    re.IGNORECASE,
)

_FIREWALL_TAMPER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\bnetsh(?:\.exe)?\b[^\r\n]*\badvfirewall\b[^\r\n]*\bset\b[^\r\n]*\bstate\s+off\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bnetsh(?:\.exe)?\b[^\r\n]*\badvfirewall\b[^\r\n]*\bfirewall\b[^\r\n]*\bdelete\b[^\r\n]*voidbox_block_",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bset-netfirewallprofile\b[^\r\n]*-enabled\s+(?:false|\$false|0)\b",
        re.IGNORECASE,
    ),
)


def _is_nonzero_policy_value(val: Any) -> bool:
    """Return True if a registry policy value represents an active non-zero restriction."""
    if val is None:
        return False
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    if isinstance(val, str):
        stripped = val.strip()
        if not stripped:
            return False
        try:
            return int(stripped, 0) != 0
        except ValueError:
            return stripped.lower() not in ("false", "off", "disabled", "no")
    if isinstance(val, (bytes, bytearray)):
        if len(val) <= 8:
            return int.from_bytes(val, "little") != 0
        return any(val)
    return bool(val)


def remediate_sabotaged_policies() -> list[str]:
    """Reset any non-zero DisableTaskMgr/RegistryTools/LockWorkstation/CMD HKCU policies to 0."""
    remediated: list[str] = []
    for subkey, value_names in REMEDIATION_POLICIES:
        try:
            read_key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_QUERY_VALUE)
        except OSError:
            continue

        flagged: list[tuple[str, Any]] = []
        try:
            for value_name in value_names:
                try:
                    val, _ = winreg.QueryValueEx(read_key, value_name)
                    if _is_nonzero_policy_value(val):
                        flagged.append((value_name, val))
                except OSError:
                    continue
        finally:
            try:
                winreg.CloseKey(read_key)
            except OSError:
                pass

        if not flagged:
            continue

        try:
            write_key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE)
        except OSError:
            continue

        try:
            for value_name, old_val in flagged:
                try:
                    winreg.SetValueEx(write_key, value_name, 0, winreg.REG_DWORD, 0)
                    remediated.append(f"Reset HKCU\\{subkey}\\{value_name} from {old_val} to 0")
                except OSError:
                    try:
                        winreg.DeleteValue(write_key, value_name)
                        remediated.append(f"Deleted sabotaged HKCU\\{subkey}\\{value_name} (was {old_val})")
                    except OSError:
                        continue
        finally:
            try:
                winreg.CloseKey(write_key)
            except OSError:
                pass

    return remediated


class SelfProtectWatchdog(BaseMonitor):
    """Monitors telemetry and HKCU policy keys for anti-analysis tampering."""

    def __init__(
        self,
        event_bus: EventBus,
        get_tracked_pids: Callable[[], set[int]],
        protect_dirs: list[str],
        on_tamper: Callable[[str, Optional[int]], None],
        own_pids: Optional[set[int]] = None,
        own_process_name: str = "",
    ) -> None:
        super().__init__("SelfProtectWatchdog", event_bus)
        self._get_tracked_pids = get_tracked_pids
        self._protect_dirs = list(protect_dirs)
        self._on_tamper = on_tamper
        self.own_pids: set[int] = set(own_pids) if own_pids is not None else get_own_process_pids()
        self.own_process_name: str = (own_process_name or get_own_process_name()).strip().lower()
        self._enabled = True
        self._triggered = False
        self._lock = threading.RLock()

    def set_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._enabled = bool(enabled)

    def reset_trigger(self) -> None:
        with self._lock:
            self._triggered = False

    def evaluate_event_for_tamper(self, ev: TelemetryEvent) -> Optional[tuple[str, Optional[int]]]:
        """Evaluate a TelemetryEvent for tamper indicators and return (reason, offending_pid) or None."""
        if ev.category == EventCategory.SELF_PROTECT:
            return None
        if ev.pid is not None and ev.pid in self.own_pids:
            return None

        if ev.category == EventCategory.REGISTRY:
            return self._evaluate_registry_tamper(ev)

        if ev.category in (EventCategory.PROCESS, EventCategory.ETW):
            return self._evaluate_process_or_etw_tamper(ev)

        if ev.category == EventCategory.FILE:
            if ev.details.get("tamper_target") == "voidbox_files":
                return (f"Attempted to corrupt/delete VoidBox files: {ev.target}", ev.pid)

        return None

    def _evaluate_registry_tamper(self, ev: TelemetryEvent) -> Optional[tuple[str, Optional[int]]]:
        has_explicit_val = any(k in ev.details for k in ("value", "new_value", "data"))
        raw_val = ev.details.get("value", ev.details.get("new_value", ev.details.get("data")))

        tamper_policy = str(ev.details.get("tamper_policy") or "").strip()
        if tamper_policy:
            if has_explicit_val and not _is_nonzero_policy_value(raw_val):
                return None
            return (f"Attempted to lock TaskMgr/Registry/CMD via policy: {tamper_policy}", ev.pid)

        action_upper = (ev.action or "").upper()
        if "DELETE" in action_upper:
            return None

        combined = f"{ev.target} {ev.summary}"
        combined_lower = combined.lower()
        matched_policy: Optional[str] = None
        for low_name, canonical in TAMPER_POLICY_LOWER.items():
            if low_name in combined_lower:
                matched_policy = canonical
                break

        if not matched_policy:
            return None

        if has_explicit_val:
            if _is_nonzero_policy_value(raw_val):
                return (
                    f"Attempted to lock TaskMgr/Registry/CMD via policy: {matched_policy}={raw_val}",
                    ev.pid,
                )
            return None

        assigned = _ASSIGNED_VALUE_RE.search(combined)
        if assigned:
            try:
                parsed = int(assigned.group(1), 0)
            except ValueError:
                parsed = 0
            if parsed != 0:
                return (
                    f"Attempted to lock TaskMgr/Registry/CMD via policy: {matched_policy}={assigned.group(1)}",
                    ev.pid,
                )
        return None

    def _evaluate_process_or_etw_tamper(self, ev: TelemetryEvent) -> Optional[tuple[str, Optional[int]]]:
        cmdline = str(
            ev.details.get("cmdline")
            or ev.details.get("command_line")
            or ev.details.get("CommandLine")
            or ev.details.get("ScriptBlockText")
            or ""
        )
        text = " ".join(part for part in (cmdline, ev.target, ev.summary) if part).strip()
        if not text:
            return None

        for fw_pat in _FIREWALL_TAMPER_PATTERNS:
            if fw_pat.search(text):
                snippet = (cmdline or ev.summary or ev.target)[:180]
                return (f"Attempted to kill protected tool or disable firewall: {snippet}", ev.pid)

        if _KILLER_CMD_RE.search(text):
            if self._targets_protected_process(text):
                snippet = (cmdline or ev.summary or ev.target)[:180]
                return (f"Attempted to kill protected tool or disable firewall: {snippet}", ev.pid)

        return None

    def _targets_protected_process(self, text: str) -> bool:
        if _PROTECTED_TOOL_RE.search(text):
            return True
        text_lower = text.lower()
        if self.own_process_name and self.own_process_name.lower() not in ("python.exe", "pythonw.exe", "py.exe"):
            name_pat = rf"(?<![a-z0-9_]){re.escape(self.own_process_name)}(?![a-z0-9_])"
            if re.search(name_pat, text_lower):
                return True
        for pid in self.own_pids:
            if pid > 0 and re.search(rf"(?<![0-9.]){pid}(?![0-9.])", text_lower):
                return True
        return False

    def _on_bus_event(self, ev: TelemetryEvent) -> None:
        if self._stop_event.is_set():
            return
        with self._lock:
            if not self._enabled or self._triggered:
                return
        hit = self.evaluate_event_for_tamper(ev)
        if hit is not None:
            reason, offending_pid = hit
            self._trigger_tamper(reason, offending_pid)

    def _poll_registry_policies(self) -> None:
        for subkey, value_names in WATCHDOG_POLL_POLICIES:
            if self._stop_event.is_set():
                return
            try:
                key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_QUERY_VALUE)
            except OSError:
                continue

            try:
                for value_name in value_names:
                    try:
                        val, _ = winreg.QueryValueEx(key, value_name)
                    except OSError:
                        continue
                    if _is_nonzero_policy_value(val):
                        self._trigger_tamper(
                            f"Attempted to lock TaskMgr/Registry/CMD via policy: {value_name}={val}",
                            None,
                        )
                        return
            finally:
                try:
                    winreg.CloseKey(key)
                except OSError:
                    pass

    def _trigger_tamper(self, reason: str, offending_pid: Optional[int]) -> None:
        with self._lock:
            if not self._enabled or self._triggered:
                return
            self._triggered = True

        reason_low = reason.lower()
        if "policy:" in reason_low:
            action = "TAMPER_POLICY_DETECTED"
        elif "kill protected tool" in reason_low or "disable firewall" in reason_low:
            action = "TAMPER_KILLER_DETECTED"
        elif "voidbox files" in reason_low:
            action = "TAMPER_FILE_DETECTED"
        else:
            action = "TAMPER_DETECTED"

        try:
            self.event_bus.emit(
                EventCategory.SELF_PROTECT,
                Severity.CRITICAL,
                action,
                reason,
                pid=offending_pid,
                target="VoidBox Self-Protect",
                details={"offending_pid": offending_pid, "reason": reason},
            )
        except Exception:
            pass

        t = threading.Thread(
            target=self._invoke_tamper_safe,
            args=(reason, offending_pid),
            name="VoidBox-TamperAction",
            daemon=True,
        )
        t.start()

    def _invoke_tamper_safe(self, reason: str, offending_pid: Optional[int]) -> None:
        try:
            self._on_tamper(reason, offending_pid)
        except Exception as exc:
            try:
                self.event_bus.emit(
                    EventCategory.SELF_PROTECT,
                    Severity.LOW,
                    "TAMPER_CALLBACK_ERROR",
                    f"Self-protect tamper callback failed: {exc}",
                    pid=offending_pid,
                )
            except Exception:
                pass

    def _run_loop(self) -> None:
        self.event_bus.subscribe(self._on_bus_event)
        try:
            self._ready_event.set()
            while not self._stop_event.is_set():
                with self._lock:
                    active = self._enabled and not self._triggered
                if active:
                    self._poll_registry_policies()
                if self._stop_event.wait(timeout=0.15):
                    break
        finally:
            self.event_bus.unsubscribe(self._on_bus_event)
