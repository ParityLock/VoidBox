"""Asynchronous ctypes + winreg Windows Registry monitor for VoidBox."""

from __future__ import annotations

import ctypes
import threading
import winreg
from ctypes import wintypes
from dataclasses import dataclass, field
from typing import Any, Optional

from voidbox.core.event_bus import EventBus
from voidbox.core.models import EventCategory, Severity
from voidbox.core.win32_native import (
    REG_NOTIFY_CHANGE_LAST_SET,
    REG_NOTIFY_CHANGE_NAME,
    WAIT_FAILED,
    WAIT_OBJECT_0,
    WAIT_TIMEOUT,
    advapi32,
    close_handle,
    create_event,
    reset_event,
    set_event,
    wait_for_multiple_objects,
)
from voidbox.monitors.base import BaseMonitor

_KEY_WOW64_64KEY = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
_KEY_NOTIFY = getattr(winreg, "KEY_NOTIFY", 0x0010)
_REG_WATCH_FILTER = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET

_TAMPER_POLICIES: dict[str, str] = {
    "disabletaskmgr": "DisableTaskMgr",
    "disableregistrytools": "DisableRegistryTools",
    "disablecmd": "DisableCMD",
}


@dataclass(frozen=True)
class _MonitoredKeySpec:
    root_hkey: int
    hive_label: str
    subkey: str
    watch_subtree: bool = False
    is_persistence: bool = True

    @property
    def display_path(self) -> str:
        return f"{self.hive_label}\\{self.subkey}"


@dataclass
class _ArmedRegistryKey:
    spec: _MonitoredKeySpec
    h_key: wintypes.HKEY
    h_event: int
    snapshot: dict[str, tuple[int, Any, str]] = field(default_factory=dict)


_MONITORED_KEY_SPECS: tuple[_MonitoredKeySpec, ...] = (
    _MonitoredKeySpec(
        winreg.HKEY_CURRENT_USER,
        "HKCU",
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        watch_subtree=False,
        is_persistence=True,
    ),
    _MonitoredKeySpec(
        winreg.HKEY_CURRENT_USER,
        "HKCU",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        watch_subtree=False,
        is_persistence=True,
    ),
    _MonitoredKeySpec(
        winreg.HKEY_LOCAL_MACHINE,
        "HKLM",
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        watch_subtree=False,
        is_persistence=True,
    ),
    _MonitoredKeySpec(
        winreg.HKEY_LOCAL_MACHINE,
        "HKLM",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        watch_subtree=False,
        is_persistence=True,
    ),
    _MonitoredKeySpec(
        winreg.HKEY_CURRENT_USER,
        "HKCU",
        r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
        watch_subtree=False,
        is_persistence=False,
    ),
    _MonitoredKeySpec(
        winreg.HKEY_CURRENT_USER,
        "HKCU",
        r"Software\Policies\Microsoft\Windows\System",
        watch_subtree=False,
        is_persistence=False,
    ),
    _MonitoredKeySpec(
        winreg.HKEY_LOCAL_MACHINE,
        "HKLM",
        r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
        watch_subtree=False,
        is_persistence=False,
    ),
    _MonitoredKeySpec(
        winreg.HKEY_LOCAL_MACHINE,
        "HKLM",
        r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        watch_subtree=False,
        is_persistence=True,
    ),
    _MonitoredKeySpec(
        winreg.HKEY_LOCAL_MACHINE,
        "HKLM",
        r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        watch_subtree=True,
        is_persistence=True,
    ),
)


def _sign_extend_hkey(root_hkey: int) -> ctypes.c_void_p:
    return ctypes.c_void_p(ctypes.c_int32(root_hkey).value)


def _format_reg_value(val: Any) -> str:
    if isinstance(val, bytes):
        hex_preview = val[:64].hex()
        if len(val) > 64:
            return f"bytes[{len(val)}]:{hex_preview}..."
        return f"bytes[{len(val)}]:{hex_preview}"
    if isinstance(val, list):
        return ", ".join(str(x) for x in val)
    if val is None:
        return ""
    return str(val)


def _is_nonzero_reg_value(val: Any) -> bool:
    if isinstance(val, int):
        return val != 0
    if isinstance(val, str):
        cleaned = val.strip().lower()
        if not cleaned:
            return False
        try:
            return int(cleaned, 0) != 0
        except ValueError:
            return cleaned not in ("false", "no", "off")
    if isinstance(val, bytes):
        return any(val)
    return bool(val)


def _read_key_values(key_handle: winreg.HKEYType, prefix: str = "") -> dict[str, tuple[int, Any, str]]:
    values: dict[str, tuple[int, Any, str]] = {}
    try:
        _, num_values, _ = winreg.QueryInfoKey(key_handle)
    except OSError:
        return values

    for idx in range(num_values):
        try:
            raw_name, raw_data, reg_type = winreg.EnumValue(key_handle, idx)
        except OSError:
            continue
        val_name = raw_name if raw_name else "(Default)"
        full_val_name = f"{prefix}\\{val_name}" if prefix else val_name
        norm_data = tuple(raw_data) if isinstance(raw_data, list) else raw_data
        values[full_val_name] = (int(reg_type), norm_data, _format_reg_value(raw_data))
    return values


def _snapshot_key(spec: _MonitoredKeySpec) -> dict[str, tuple[int, Any, str]]:
    snapshot: dict[str, tuple[int, Any, str]] = {}
    access = winreg.KEY_READ | _KEY_WOW64_64KEY
    try:
        with winreg.OpenKey(spec.root_hkey, spec.subkey, 0, access) as key_handle:
            snapshot.update(_read_key_values(key_handle))
            if spec.watch_subtree:
                try:
                    num_subkeys, _, _ = winreg.QueryInfoKey(key_handle)
                except OSError:
                    num_subkeys = 0
                for idx in range(num_subkeys):
                    try:
                        sub_name = winreg.EnumKey(key_handle, idx)
                    except OSError:
                        continue
                    try:
                        with winreg.OpenKey(key_handle, sub_name, 0, access) as sub_handle:
                            snapshot.update(_read_key_values(sub_handle, prefix=sub_name))
                    except OSError:
                        continue
    except OSError:
        pass
    return snapshot


class RegistryMonitor(BaseMonitor):
    """Real-time Windows Registry monitor using RegNotifyChangeKeyValue + winreg diffing."""

    def __init__(self, event_bus: EventBus) -> None:
        super().__init__("RegistryMonitor", event_bus)
        self._state_lock = threading.Lock()
        self._win_stop_event: int = 0

    def _on_stop_signal(self) -> None:
        with self._state_lock:
            if self._win_stop_event:
                set_event(self._win_stop_event)

    def _run_loop(self) -> None:
        with self._state_lock:
            if self._stop_event.is_set():
                self._ready_event.set()
                return
            self._win_stop_event = create_event(manual_reset=True, initial_state=False)

        armed_keys: list[_ArmedRegistryKey] = []

        try:
            for spec in _MONITORED_KEY_SPECS:
                if self._stop_event.is_set():
                    break
                armed = self._open_and_arm_key(spec)
                if armed is not None:
                    armed_keys.append(armed)

            self._ready_event.set()

            while not self._stop_event.is_set():
                handles = [entry.h_event for entry in armed_keys]
                stop_idx = len(handles)
                handles.append(self._win_stop_event)

                wait_res = wait_for_multiple_objects(handles, timeout_ms=1000)
                if self._stop_event.is_set():
                    break
                if wait_res == WAIT_TIMEOUT:
                    continue
                if wait_res == WAIT_FAILED:
                    break
                if wait_res == WAIT_OBJECT_0 + stop_idx:
                    break

                if WAIT_OBJECT_0 <= wait_res < WAIT_OBJECT_0 + stop_idx:
                    idx = wait_res - WAIT_OBJECT_0
                    entry = armed_keys[idx]

                    reset_event(entry.h_event)
                    rearmed = self._arm_notify(entry.h_key, entry.h_event, entry.spec.watch_subtree)

                    self._diff_and_emit(entry)

                    if not rearmed:
                        self._close_armed_entry(entry)
                        armed_keys.pop(idx)
        finally:
            for entry in armed_keys:
                self._close_armed_entry(entry)
            with self._state_lock:
                win_ev = self._win_stop_event
                self._win_stop_event = 0
            close_handle(win_ev)

    def _open_and_arm_key(self, spec: _MonitoredKeySpec) -> Optional[_ArmedRegistryKey]:
        h_key = wintypes.HKEY()
        access = winreg.KEY_READ | _KEY_NOTIFY | _KEY_WOW64_64KEY
        rc = advapi32.RegOpenKeyExW(
            _sign_extend_hkey(spec.root_hkey),
            spec.subkey,
            0,
            access,
            ctypes.byref(h_key),
        )
        if rc != 0 or not h_key.value:
            return None

        h_event = 0
        try:
            h_event = create_event(manual_reset=True, initial_state=False)
            initial_snap = _snapshot_key(spec)
            if not self._arm_notify(h_key, h_event, spec.watch_subtree):
                advapi32.RegCloseKey(h_key)
                close_handle(h_event)
                return None
            return _ArmedRegistryKey(
                spec=spec,
                h_key=h_key,
                h_event=h_event,
                snapshot=initial_snap,
            )
        except Exception:
            try:
                advapi32.RegCloseKey(h_key)
            except Exception:
                pass
            close_handle(h_event)
            return None

    @staticmethod
    def _arm_notify(h_key: wintypes.HKEY, h_event: int, watch_subtree: bool) -> bool:
        rc = advapi32.RegNotifyChangeKeyValue(
            h_key,
            bool(watch_subtree),
            _REG_WATCH_FILTER,
            wintypes.HANDLE(h_event),
            True,
        )
        return rc == 0

    @staticmethod
    def _close_armed_entry(entry: _ArmedRegistryKey) -> None:
        try:
            if entry.h_key and entry.h_key.value:
                advapi32.RegCloseKey(entry.h_key)
        except Exception:
            pass
        close_handle(entry.h_event)

    def _diff_and_emit(self, entry: _ArmedRegistryKey) -> None:
        old_snap = entry.snapshot
        new_snap = _snapshot_key(entry.spec)
        entry.snapshot = new_snap
        display_path = entry.spec.display_path

        for val_name, new_tuple in new_snap.items():
            old_tuple = old_snap.get(val_name)
            if old_tuple == new_tuple:
                continue

            reg_type, raw_val, new_str = new_tuple
            old_str = old_tuple[2] if old_tuple is not None else ""
            leaf_name = val_name.rsplit("\\", 1)[-1]
            canon_tamper = _TAMPER_POLICIES.get(leaf_name.lower())

            if canon_tamper is not None and _is_nonzero_reg_value(raw_val):
                self.event_bus.emit(
                    EventCategory.REGISTRY,
                    Severity.CRITICAL,
                    "REG_SET",
                    f"Registry tamper policy enabled: {display_path}\\{val_name} = {new_str}",
                    target=f"{display_path}\\{val_name}",
                    details={
                        "tamper_policy": canon_tamper,
                        "value_name": canon_tamper,
                        "new_value": new_str,
                        "old_value": old_str,
                        "key_path": display_path,
                        "reg_type": reg_type,
                    },
                )
                continue

            if entry.spec.is_persistence:
                sev = Severity.HIGH
            elif leaf_name.lower() == "enablelua" and not _is_nonzero_reg_value(raw_val):
                sev = Severity.HIGH
            elif leaf_name.lower() == "disablelockworkstation" and _is_nonzero_reg_value(raw_val):
                sev = Severity.HIGH
            else:
                sev = Severity.MEDIUM if _is_nonzero_reg_value(raw_val) else Severity.INFO

            self.event_bus.emit(
                EventCategory.REGISTRY,
                sev,
                "REG_SET",
                f"Registry value set: {display_path}\\{val_name} = {new_str}",
                target=f"{display_path}\\{val_name}",
                details={
                    "key_path": display_path,
                    "value_name": val_name,
                    "new_value": new_str,
                    "old_value": old_str,
                    "reg_type": reg_type,
                },
            )

        for val_name, old_tuple in old_snap.items():
            if val_name in new_snap:
                continue
            _, _, old_str = old_tuple
            self.event_bus.emit(
                EventCategory.REGISTRY,
                Severity.LOW,
                "REG_DELETE",
                f"Registry value deleted: {display_path}\\{val_name}",
                target=f"{display_path}\\{val_name}",
                details={
                    "key_path": display_path,
                    "value_name": val_name,
                    "old_value": old_str,
                },
            )
