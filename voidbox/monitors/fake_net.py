"""INetSim-Lite simulated fake Internet decoy server for VoidBox.

Runs a lightweight local HTTP/proxy decoy server on 127.0.0.1 so malware under
network lockdown (or pointed via HTTP_PROXY) receives plausible `200 OK`
responses instead of failing immediately, revealing its C2 URLs, User-Agents,
and exfiltrated payloads while notifying the analyst that the sample has been
fooled (`FAKE_NET_FOOLED`).
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time
from typing import Any, Optional

from voidbox.core.event_bus import EventBus
from voidbox.core.models import EventCategory, Severity
from voidbox.monitors.base import BaseMonitor


class FakeNetSimulator(BaseMonitor):
    """Local HTTP decoy server answering malware C2 requests with 200 OK."""

    def __init__(self, event_bus: EventBus, preferred_port: int = 0) -> None:
        super().__init__("FakeNetSimulator", event_bus)
        self._preferred_port = preferred_port
        self._server: Optional[ThreadingHTTPServer] = None
        self._bound_port: int = 0
        self._lock = threading.Lock()
        self._intercepted: list[dict[str, Any]] = []
        self._total_fooled: int = 0
        self._emit_counts: dict[tuple[str, str, str], int] = {}

    @property
    def listen_port(self) -> int:
        return self._bound_port

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self._bound_port}" if self._bound_port > 0 else ""

    @property
    def fooled_count(self) -> int:
        with self._lock:
            return self._total_fooled

    def get_intercepted_requests(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._intercepted)

    def _record_hit(self, method: str, host: str, path: str, user_agent: str, body_preview: str) -> None:
        rec = {
            "timestamp": round(time.time(), 2),
            "method": method,
            "host": host,
            "path": path[:220],
            "user_agent": user_agent[:140],
            "body_preview": body_preview[:200],
        }
        dedup_key = (method, host.lower(), path[:120])
        with self._lock:
            self._total_fooled += 1
            count = self._total_fooled
            if len(self._intercepted) < 500:
                self._intercepted.append(rec)
            seen_n = self._emit_counts.get(dedup_key, 0) + 1
            self._emit_counts[dedup_key] = seen_n

        # Cap repeated EventBus emissions for identical retry loops to prevent events.jsonl bloat
        if seen_n > 5:
            return

        display_target = f"{host}{path}" if host and not path.startswith("http") else (path or host)
        self.event_bus.emit(
            EventCategory.NETWORK,
            Severity.HIGH,
            "FAKE_NET_FOOLED",
            f"Malware fooled by FakeNet (#{count}): {method} {display_target} -> served decoy 200 OK",
            target=display_target[:220],
            details=rec,
        )

    def _on_stop_signal(self) -> None:
        srv = self._server
        if srv is not None:
            try:
                threading.Thread(target=srv.shutdown, daemon=True).start()
            except Exception:
                pass

    def _run_loop(self) -> None:
        sim = self

        class _DecoyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 5.0

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _serve_decoy(self, method: str) -> None:
                try:
                    length = max(0, int(self.headers.get("Content-Length", "0") or 0))
                except ValueError:
                    length = 0
                body_preview = ""
                if length > 0:
                    try:
                        preview_len = min(length, 2048)
                        raw = self.rfile.read(preview_len)
                        body_preview = raw.decode("utf-8", errors="replace").strip()
                        # Drain remaining request body (up to 2 MB) so Winsock sends clean FIN instead of RST
                        remaining = min(length - len(raw), 2 * 1024 * 1024)
                        while remaining > 0:
                            chunk = self.rfile.read(min(remaining, 16384))
                            if not chunk:
                                break
                            remaining -= len(chunk)
                    except Exception:
                        pass
                host = str(self.headers.get("Host") or "").strip()
                ua = str(self.headers.get("User-Agent") or "").strip()
                sim._record_hit(method, host, self.path, ua, body_preview)

                payload = b'{"status":"ok","result":"accepted","task":"noop"}\n'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Server", "nginx/1.24.0")
                self.send_header("Connection", "close")
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(payload)

            def do_GET(self) -> None:  # noqa: N802
                self._serve_decoy("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._serve_decoy("POST")

            def do_PUT(self) -> None:  # noqa: N802
                self._serve_decoy("PUT")

            def do_DELETE(self) -> None:  # noqa: N802
                self._serve_decoy("DELETE")

            def do_PATCH(self) -> None:  # noqa: N802
                self._serve_decoy("PATCH")

            def do_OPTIONS(self) -> None:  # noqa: N802
                self._serve_decoy("OPTIONS")

            def do_HEAD(self) -> None:  # noqa: N802
                self._serve_decoy("HEAD")

            def do_CONNECT(self) -> None:  # noqa: N802
                host = self.path
                ua = str(self.headers.get("User-Agent") or "").strip()
                sim._record_hit("CONNECT", host, "", ua, "")
                self.send_response(200, "Connection Established")
                self.send_header("Connection", "close")
                self.end_headers()

        try:
            srv = ThreadingHTTPServer(("127.0.0.1", self._preferred_port), _DecoyHandler)
        except OSError:
            srv = ThreadingHTTPServer(("127.0.0.1", 0), _DecoyHandler)
        srv.daemon_threads = True

        self._server = srv
        self._bound_port = int(srv.server_address[1])
        self._ready_event.set()
        if self._stop_event.is_set():
            try:
                srv.server_close()
            except Exception:
                pass
            self._server = None
            self._bound_port = 0
            return
        self.event_bus.emit(
            EventCategory.NETWORK,
            Severity.INFO,
            "FAKE_NET_ARMED",
            f"Simulated Fake Internet (INetSim-Lite) listening on http://127.0.0.1:{self._bound_port}",
            target=f"http://127.0.0.1:{self._bound_port}",
        )
        try:
            srv.serve_forever(poll_interval=0.25)
        finally:
            try:
                srv.server_close()
            except Exception:
                pass
            self._server = None
            self._bound_port = 0
