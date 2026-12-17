"""Win32 clipboard monitor for ClipBanker/crypto-clipper and ClickFix detection."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import re
from typing import Callable, Optional

from voidbox.core.event_bus import EventBus
from voidbox.core.models import EventCategory, Severity
from voidbox.monitors.base import BaseMonitor

CF_UNICODETEXT = 13

_CRYPTO_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("BTC_BECH32", re.compile(r"\bbc1[ac-hj-np-z02-9]{25,62}\b")),
    ("BTC_LEGACY", re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")),
    ("ETH", re.compile(r"\b0x[a-fA-F0-9]{40}\b")),
    ("TRX", re.compile(r"\bT[A-Za-z1-9]{33}\b")),
    ("XMR", re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")),
    ("LTC", re.compile(r"\bltc1[ac-hj-np-z02-9]{25,62}\b")),
]

_CLICKFIX_CLIPBOARD_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "PowerShell encoded/download cradle",
        re.compile(
            r"(?:powershell|pwsh)[^\r\n]{0,160}(?:-e(?:nc(?:odedcommand)?)?\b|downloadstring|invoke-webrequest|\biwr\b|\biex\b|frombase64string)",
            re.IGNORECASE,
        ),
    ),
    (
        "MSHTA remote URL execution",
        re.compile(r"\bmshta(?:\.exe)?\s+[^\r\n]{0,40}https?://", re.IGNORECASE),
    ),
    (
        "Certutil remote download",
        re.compile(r"\bcertutil(?:\.exe)?\s+[^\r\n]{0,80}-urlcache", re.IGNORECASE),
    ),
    (
        "Curl/Bitsadmin staged execution",
        re.compile(r"\b(?:curl|bitsadmin)(?:\.exe)?\b[^\r\n]{0,120}(?:https?://|\|\s*(?:cmd|powershell|sh))", re.IGNORECASE),
    ),
]


def detect_crypto_addresses(text: str) -> list[tuple[str, str]]:
    """Return list of (coin_type, address) matched in clipboard text."""
    if not text or len(text) > 8192:
        return []
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for coin, pat in _CRYPTO_PATTERNS:
        for m in pat.finditer(text):
            addr = m.group(0)
            if addr not in seen:
                seen.add(addr)
                found.append((coin, addr))
    return found


def detect_clickfix_clipboard_cmd(text: str) -> Optional[str]:
    """Return matched ClickFix / LOLBin label if clipboard text contains an active lure."""
    if not text or len(text) > 16384:
        return None
    normalized = re.sub(r"\^([A-Za-z0-9:/\\.\-_&|%])", r"\1", text).replace("`", "")
    for label, pat in _CLICKFIX_CLIPBOARD_PATTERNS:
        if pat.search(normalized):
            return label
    return None


_user32 = ctypes.WinDLL("user32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

_user32.GetClipboardSequenceNumber.argtypes = []
_user32.GetClipboardSequenceNumber.restype = wintypes.DWORD

_user32.GetClipboardOwner.argtypes = []
_user32.GetClipboardOwner.restype = wintypes.HWND

_user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
_user32.GetWindowThreadProcessId.restype = wintypes.DWORD

_user32.OpenClipboard.argtypes = [wintypes.HWND]
_user32.OpenClipboard.restype = wintypes.BOOL

_user32.CloseClipboard.argtypes = []
_user32.CloseClipboard.restype = wintypes.BOOL

_user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
_user32.IsClipboardFormatAvailable.restype = wintypes.BOOL

_user32.GetClipboardData.argtypes = [wintypes.UINT]
_user32.GetClipboardData.restype = wintypes.HANDLE

_kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
_kernel32.GlobalLock.restype = wintypes.LPVOID

_kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
_kernel32.GlobalUnlock.restype = wintypes.BOOL

_kernel32.GlobalSize.argtypes = [wintypes.HGLOBAL]
_kernel32.GlobalSize.restype = ctypes.c_size_t


def _get_clipboard_sequence_number() -> int:
    try:
        return int(_user32.GetClipboardSequenceNumber())
    except Exception:
        return 0


def _get_clipboard_owner_pid() -> Optional[int]:
    try:
        hwnd = _user32.GetClipboardOwner()
        if not hwnd:
            return None
        pid = wintypes.DWORD(0)
        _user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
        return int(pid.value) if pid.value else None
    except Exception:
        return None


def _read_clipboard_unicode_text(max_chars: int = 8192) -> Optional[str]:
    if not _user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
        return None
    if not _user32.OpenClipboard(None):
        return None
    try:
        handle = _user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return None
        byte_size = int(_kernel32.GlobalSize(wintypes.HGLOBAL(handle)))
        if byte_size <= 0:
            return ""
        avail_wchars = byte_size // 2
        if avail_wchars <= 0:
            return ""
        ptr = _kernel32.GlobalLock(wintypes.HGLOBAL(handle))
        if not ptr:
            return None
        try:
            read_wchars = min(max_chars, avail_wchars)
            raw = ctypes.wstring_at(ptr, read_wchars)
            return raw.split("\x00", 1)[0] if raw else ""
        finally:
            _kernel32.GlobalUnlock(wintypes.HGLOBAL(handle))
    except Exception:
        return None
    finally:
        try:
            _user32.CloseClipboard()
        except Exception:
            pass


class ClipboardMonitor(BaseMonitor):
    """Watches Win32 clipboard sequence changes, owner PID, crypto swaps, and ClickFix lures."""

    def __init__(
        self,
        event_bus: EventBus,
        get_tracked_pids: Callable[[], set[int]],
        get_process_name: Callable[[int], str],
        own_pids: Optional[set[int]] = None,
        poll_interval: float = 0.25,
    ) -> None:
        super().__init__("ClipboardMonitor", event_bus)
        self._get_tracked_pids = get_tracked_pids
        self._get_process_name = get_process_name
        self._own_pids = set(own_pids or set())
        self._poll_interval = poll_interval
        self._last_seq: int = 0
        self._last_text: str = ""
        self._last_crypto: list[tuple[str, str]] = []

    def _run_loop(self) -> None:
        self._last_seq = _get_clipboard_sequence_number()
        initial = _read_clipboard_unicode_text()
        if initial:
            self._last_text = initial
            self._last_crypto = detect_crypto_addresses(initial)
        self._ready_event.set()

        retry_seq = -1
        retry_count = 0
        while not self._stop_event.is_set():
            seq = _get_clipboard_sequence_number()
            if seq != self._last_seq:
                if self._handle_change():
                    self._last_seq = seq
                    retry_seq = -1
                    retry_count = 0
                else:
                    if retry_seq == seq:
                        retry_count += 1
                    else:
                        retry_seq = seq
                        retry_count = 1
                    if retry_count >= 5:
                        self._last_seq = seq
                        retry_seq = -1
                        retry_count = 0
            self._stop_event.wait(timeout=self._poll_interval)

    def _handle_change(self) -> bool:
        owner_pid = _get_clipboard_owner_pid()
        if owner_pid is not None and owner_pid in self._own_pids:
            return True

        new_text = _read_clipboard_unicode_text()
        if new_text is None:
            return False
        if new_text == self._last_text:
            return True

        tracked = self._get_tracked_pids()
        is_target_owner = owner_pid is not None and owner_pid in tracked
        proc_name = self._get_process_name(owner_pid) if owner_pid is not None else ""
        if not proc_name and owner_pid is not None:
            try:
                import psutil

                proc_name = psutil.Process(owner_pid).name()
            except Exception:
                proc_name = f"pid_{owner_pid}"

        new_crypto = detect_crypto_addresses(new_text)
        clickfix_label = detect_clickfix_clipboard_cmd(new_text)
        preview = new_text.replace("\r", " ").replace("\n", " ").strip()[:180]

        if self._last_crypto and new_crypto:
            old_addrs = {addr for _, addr in self._last_crypto}
            new_addrs = {addr for _, addr in new_crypto}
            if old_addrs != new_addrs:
                old_coin, old_sample = self._last_crypto[0]
                new_coin, new_sample = new_crypto[0]
                self.event_bus.emit(
                    EventCategory.EVASION,
                    Severity.CRITICAL,
                    "CLIPBOARD_CRYPTO_SWAP",
                    f"Crypto clipboard hijack detected ({old_coin} -> {new_coin}): {old_sample[:14]}... replaced with {new_sample[:14]}...",
                    pid=owner_pid,
                    process_name=proc_name,
                    target=f"{new_coin}:{new_sample}",
                    details={
                        "old_addresses": [a for _, a in self._last_crypto[:4]],
                        "new_addresses": [a for _, a in new_crypto[:4]],
                        "owner_pid": owner_pid,
                        "is_target_owner": is_target_owner,
                    },
                )
        elif clickfix_label:
            self.event_bus.emit(
                EventCategory.EVASION,
                Severity.HIGH,
                "CLIPBOARD_SUSPICIOUS_CMD",
                f"Suspicious command written to clipboard ({clickfix_label}): {preview}",
                pid=owner_pid,
                process_name=proc_name,
                target=clickfix_label,
                details={
                    "command_preview": preview,
                    "clickfix_label": clickfix_label,
                    "owner_pid": owner_pid,
                    "is_target_owner": is_target_owner,
                },
            )
        elif is_target_owner:
            self.event_bus.emit(
                EventCategory.EVASION,
                Severity.LOW,
                "CLIPBOARD_MODIFIED",
                f"Target process modified clipboard ({len(new_text)} chars): {preview}",
                pid=owner_pid,
                process_name=proc_name,
                target=proc_name or str(owner_pid),
                details={
                    "length": len(new_text),
                    "preview": preview,
                    "owner_pid": owner_pid,
                },
            )
        return True

        self._last_text = new_text
        self._last_crypto = new_crypto
