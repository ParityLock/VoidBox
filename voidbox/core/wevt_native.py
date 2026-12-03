"""Pure-ctypes Win32 Event Log real-time pull subscriber (`wevtapi.dll`).

Replaces repeated `wevtutil.exe` subprocess spawning with native Win32
`EvtSubscribe(..., EvtSubscribeToFutureEvents)` backed by a Win32 signal event
handle (`EvtNext` + `EvtRender`), delivering sub-50ms push notifications with
zero subprocess overhead and 64-bit handle safety.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os

from voidbox.core.win32_native import close_handle, create_event

EVT_HANDLE = wintypes.HANDLE
EvtSubscribeToFutureEvents = 1
EvtRenderEventXml = 1
ERROR_NO_MORE_ITEMS = 259
ERROR_INSUFFICIENT_BUFFER = 122

try:
    wevtapi = ctypes.WinDLL("wevtapi", use_last_error=True) if os.name == "nt" else None
except Exception:
    wevtapi = None  # type: ignore[assignment]

if wevtapi is not None:
    try:
        wevtapi.EvtSubscribe.argtypes = [
            EVT_HANDLE,
            wintypes.HANDLE,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            EVT_HANDLE,
            wintypes.LPVOID,
            wintypes.LPVOID,
            wintypes.DWORD,
        ]
        wevtapi.EvtSubscribe.restype = EVT_HANDLE

        wevtapi.EvtNext.argtypes = [
            EVT_HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(EVT_HANDLE),
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        wevtapi.EvtNext.restype = wintypes.BOOL

        wevtapi.EvtRender.argtypes = [
            EVT_HANDLE,
            EVT_HANDLE,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        wevtapi.EvtRender.restype = wintypes.BOOL

        wevtapi.EvtClose.argtypes = [EVT_HANDLE]
        wevtapi.EvtClose.restype = wintypes.BOOL
    except Exception:
        wevtapi = None  # type: ignore[assignment]


def _render_event_xml(ev_handle: int) -> str:
    if wevtapi is None or not ev_handle:
        return ""
    buf_used = wintypes.DWORD(0)
    prop_cnt = wintypes.DWORD(0)
    init_bytes = 8192
    buf = ctypes.create_string_buffer(init_bytes)
    ok = wevtapi.EvtRender(
        None,
        EVT_HANDLE(ev_handle),
        EvtRenderEventXml,
        init_bytes,
        buf,
        ctypes.byref(buf_used),
        ctypes.byref(prop_cnt),
    )
    if not ok:
        err = ctypes.get_last_error()
        if err == ERROR_INSUFFICIENT_BUFFER and 0 < buf_used.value <= 262144:
            need = int(buf_used.value)
            buf = ctypes.create_string_buffer(need)
            ok = wevtapi.EvtRender(
                None,
                EVT_HANDLE(ev_handle),
                EvtRenderEventXml,
                need,
                buf,
                ctypes.byref(buf_used),
                ctypes.byref(prop_cnt),
            )
    if not ok or buf_used.value == 0:
        return ""
    raw = buf.raw[: int(buf_used.value)]
    return raw.decode("utf-16-le", errors="replace").rstrip("\x00")


class WevtPullSubscription:
    """Real-time pull subscription on a Windows Event Log / ETW operational channel."""

    def __init__(self, channel: str, xpath: str = "*") -> None:
        self.channel = channel
        self.xpath = xpath
        self._signal_event: int = 0
        self._sub_handle: int = 0

    @property
    def is_open(self) -> bool:
        return bool(self._sub_handle)

    @property
    def signal_handle(self) -> int:
        return self._signal_event

    def open(self) -> bool:
        if wevtapi is None:
            return False
        try:
            sig = create_event(manual_reset=False, initial_state=False)
        except Exception:
            return False
        sub = wevtapi.EvtSubscribe(
            None,
            wintypes.HANDLE(sig),
            self.channel,
            self.xpath,
            None,
            None,
            None,
            EvtSubscribeToFutureEvents,
        )
        if not sub:
            close_handle(sig)
            return False
        self._signal_event = int(sig)
        self._sub_handle = int(sub)
        return True

    def drain_xml_events(self, max_events: int = 32) -> list[str]:
        if wevtapi is None or not self._sub_handle:
            return []
        out: list[str] = []
        batch_size = 8
        handles = (EVT_HANDLE * batch_size)()
        returned = wintypes.DWORD(0)

        while len(out) < max_events:
            ok = wevtapi.EvtNext(
                EVT_HANDLE(self._sub_handle),
                batch_size,
                handles,
                0,
                0,
                ctypes.byref(returned),
            )
            if not ok:
                break
            cnt = int(returned.value)
            if cnt <= 0:
                break
            for i in range(cnt):
                h_val = int(handles[i] or 0)
                if h_val:
                    try:
                        xml_str = _render_event_xml(h_val)
                        if xml_str:
                            out.append(xml_str)
                    finally:
                        try:
                            wevtapi.EvtClose(EVT_HANDLE(h_val))
                        except Exception:
                            pass
                handles[i] = None
        return out

    def close(self) -> None:
        if wevtapi is not None and self._sub_handle:
            try:
                wevtapi.EvtClose(EVT_HANDLE(self._sub_handle))
            except Exception:
                pass
            self._sub_handle = 0
        if self._signal_event:
            close_handle(self._signal_event)
            self._signal_event = 0


def open_channel_subscriptions(specs: list[tuple[str, str]]) -> list[WevtPullSubscription]:
    """Open real-time subscriptions for `(channel, xpath)` pairs, skipping unavailable channels."""
    opened: list[WevtPullSubscription] = []
    for channel, xpath in specs:
        sub = WevtPullSubscription(channel, xpath)
        if sub.open():
            opened.append(sub)
    return opened
