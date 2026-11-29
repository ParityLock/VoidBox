"""Thread-safe EventBus with live GUI drain queue and tamper-resistant JSONL persistence."""

from __future__ import annotations

import json
import os
import queue
import threading
import time
from datetime import datetime, timezone
from typing import IO, Any, Callable, Optional

from voidbox.core.models import EventCategory, Severity, TelemetryEvent
from voidbox.core.win32_native import open_tamper_resistant_append_file

SubscriberFn = Callable[[TelemetryEvent], None]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class EventBus:
    """Central event dispatcher for VoidBox monitors, heuristics, GUI, and disk logs."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._events: list[TelemetryEvent] = []
        self._subscribers: list[SubscriberFn] = []
        self._gui_queue: queue.Queue[TelemetryEvent] = queue.Queue()
        self._counter = 0
        self._start_perf: float = time.perf_counter()
        self._log_files: list[tuple[str, IO[str]]] = []
        self._last_fsync: float = time.perf_counter()

    def reset(self) -> None:
        with self._lock:
            self.close_log_files()
            self._events.clear()
            self._counter = 0
            self._start_perf = time.perf_counter()
            self._last_fsync = self._start_perf
            while not self._gui_queue.empty():
                try:
                    self._gui_queue.get_nowait()
                except queue.Empty:
                    break

    def set_start_time(self, perf_counter_val: Optional[float] = None) -> None:
        with self._lock:
            self._start_perf = perf_counter_val if perf_counter_val is not None else time.perf_counter()

    def elapsed_ms(self) -> float:
        return max(0.0, (time.perf_counter() - self._start_perf) * 1000.0)

    def subscribe(self, fn: SubscriberFn) -> None:
        with self._lock:
            if fn not in self._subscribers:
                self._subscribers.append(fn)

    def unsubscribe(self, fn: SubscriberFn) -> None:
        with self._lock:
            if fn in self._subscribers:
                self._subscribers.remove(fn)

    def attach_log_files(self, paths: list[str]) -> list[str]:
        """Open tamper-resistant append-only JSONL files for real-time mirrored logging."""
        opened: list[str] = []
        with self._lock:
            self.close_log_files()
            for p in paths:
                if not p:
                    continue
                try:
                    fh = open_tamper_resistant_append_file(p)
                    self._log_files.append((p, fh))
                    opened.append(p)
                except Exception:
                    continue
        return opened

    def close_log_files(self) -> None:
        with self._lock:
            for _, fh in self._log_files:
                try:
                    fh.flush()
                    os.fsync(fh.fileno())
                except Exception:
                    pass
                try:
                    fh.close()
                except Exception:
                    pass
            self._log_files.clear()

    def emit(
        self,
        category: EventCategory,
        severity: Severity,
        action: str,
        summary: str,
        *,
        pid: Optional[int] = None,
        process_name: str = "",
        target: str = "",
        details: Optional[dict[str, Any]] = None,
        elapsed_ms: Optional[float] = None,
    ) -> TelemetryEvent:
        with self._lock:
            self._counter += 1
            ev = TelemetryEvent(
                event_id=self._counter,
                timestamp_iso=utc_now_iso(),
                elapsed_ms=round(self.elapsed_ms() if elapsed_ms is None else elapsed_ms, 2),
                category=category,
                severity=severity,
                pid=pid,
                process_name=process_name,
                action=action,
                target=target,
                summary=summary,
                details=dict(details) if details else {},
            )
            self._events.append(ev)
            self._gui_queue.put_nowait(ev)
            self._write_to_logs_locked(ev)
            subscribers = list(self._subscribers)

        for fn in subscribers:
            try:
                fn(ev)
            except Exception:
                pass
        return ev

    def _write_to_logs_locked(self, ev: TelemetryEvent) -> None:
        if not self._log_files:
            return
        line = json.dumps(ev.to_dict(), ensure_ascii=False) + "\n"
        now = time.perf_counter()
        force_sync = ev.severity in (Severity.HIGH, Severity.CRITICAL) or (now - self._last_fsync >= 0.25)
        for _, fh in self._log_files:
            try:
                fh.write(line)
                fh.flush()
                if force_sync:
                    os.fsync(fh.fileno())
            except Exception:
                pass
        if force_sync:
            self._last_fsync = now

    def drain_gui_queue(self, max_items: int = 200) -> list[TelemetryEvent]:
        batch: list[TelemetryEvent] = []
        for _ in range(max_items):
            try:
                batch.append(self._gui_queue.get_nowait())
            except queue.Empty:
                break
        return batch

    def get_all_events(self) -> list[TelemetryEvent]:
        with self._lock:
            return list(self._events)
