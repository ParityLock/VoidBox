"""Abstract base class for background behavioral monitors."""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from typing import Optional

from voidbox.core.event_bus import EventBus
from voidbox.core.models import EventCategory, Severity


class BaseMonitor(ABC):
    """Lifecycle-managed background thread monitor with pre-armed ready synchronization."""

    def __init__(self, name: str, event_bus: EventBus) -> None:
        self.name = name
        self.event_bus = event_bus
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running and self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._ready_event.clear()
        self._running = True
        self._thread = threading.Thread(target=self._thread_entry, name=f"VoidBox-{self.name}", daemon=True)
        self._thread.start()

    def wait_ready(self, timeout: float = 3.0) -> bool:
        return self._ready_event.wait(timeout=timeout)

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        self._on_stop_signal()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._running = False

    def _on_stop_signal(self) -> None:
        """Optional hook for subclasses to cancel blocking Win32 I/O."""

    def _thread_entry(self) -> None:
        try:
            self._run_loop()
        except Exception as exc:
            self._ready_event.set()
            try:
                self.event_bus.emit(
                    EventCategory.SYSTEM,
                    Severity.LOW,
                    "MONITOR_ERROR",
                    f"Monitor {self.name} error: {exc}",
                    target=self.name,
                )
            except Exception:
                pass
        finally:
            self._running = False

    @abstractmethod
    def _run_loop(self) -> None:
        """Subclass main monitor loop. Must call self._ready_event.set() once armed."""
