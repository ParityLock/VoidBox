"""Driverless Windows Raw-Socket PCAP-Lite writer and TLS SNI / HTTP Host inspector.

Uses native Windows `SIO_RCVALL` raw IPv4 sockets (available automatically when
VoidBox runs elevated as Admin, with zero Npcap/WinPcap drivers required) to:
  1. Extract plaintext TLS ClientHello Server Name Indication (SNI) hostnames
     for deeper C2 inspection even when malware bypasses the OS DNS cache.
  2. Extract HTTP `Host:` headers and request paths on cleartext TCP traffic.
  3. Stream captured IPv4 packets into a Wireshark-compatible `capture_lite.pcap`
     file (LINKTYPE_RAW = 101) inside the session report folder.
"""

from __future__ import annotations

import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any, Optional

import psutil

from voidbox.core.allowlist import load_baseline_allowlist
from voidbox.core.event_bus import EventBus
from voidbox.core.models import EventCategory, Severity
from voidbox.monitors.base import BaseMonitor

_HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")
_PCAP_GLOBAL_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)  # LINKTYPE_RAW


def parse_tls_client_hello_sni(payload: bytes) -> Optional[str]:
    """Parse a TLS ClientHello TCP payload and return the SNI hostname if present."""
    n = len(payload)
    # Minimum TLS record header (5) + handshake header (4) + version (2) + random (32) = 43
    if n < 43:
        return None
    # ContentType 0x16 = Handshake, ProtocolVersion 0x03 0x00..0x04
    if payload[0] != 0x16 or payload[1] != 0x03 or payload[2] > 0x04:
        return None
    # HandshakeType 0x01 = ClientHello
    if payload[5] != 0x01:
        return None

    offset = 5 + 4 + 2 + 32  # 43
    if offset >= n:
        return None

    # Session ID
    sess_len = payload[offset]
    offset += 1 + sess_len
    if offset + 2 > n:
        return None

    # Cipher Suites
    cipher_len = struct.unpack("!H", payload[offset : offset + 2])[0]
    offset += 2 + cipher_len
    if offset + 1 > n:
        return None

    # Compression Methods
    comp_len = payload[offset]
    offset += 1 + comp_len
    if offset + 2 > n:
        return None

    # Extensions block
    ext_total_len = struct.unpack("!H", payload[offset : offset + 2])[0]
    offset += 2
    ext_end = min(n, offset + ext_total_len)

    while offset + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", payload[offset : offset + 4])
        offset += 4
        if offset + ext_len > ext_end:
            break
        if ext_type == 0x0000 and ext_len >= 5:  # server_name extension
            list_len = struct.unpack("!H", payload[offset : offset + 2])[0]
            pos = offset + 2
            list_end = min(offset + ext_len, pos + list_len)
            while pos + 3 <= list_end:
                name_type = payload[pos]
                name_len = struct.unpack("!H", payload[pos + 1 : pos + 3])[0]
                pos += 3
                if pos + name_len > list_end:
                    break
                if name_type == 0x00 and name_len > 0:
                    try:
                        host = payload[pos : pos + name_len].decode("ascii", errors="strict").strip().lower()
                        if host and "." in host and len(host) <= 253:
                            return host
                    except Exception:
                        return None
                pos += name_len
        offset += ext_len
    return None


def parse_http_host_header(payload: bytes) -> Optional[tuple[str, str]]:
    """Extract (host, request_path) from a cleartext HTTP request payload."""
    if not payload or not payload.startswith(_HTTP_METHODS):
        return None
    header_end = payload.find(b"\r\n\r\n")
    head = payload[: header_end if header_end != -1 else min(len(payload), 1024)]
    try:
        lines = head.decode("latin-1", errors="replace").split("\r\n")
    except Exception:
        return None
    if not lines:
        return None
    parts = lines[0].split(" ")
    req_path = parts[1] if len(parts) >= 2 else "/"
    for line in lines[1:]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip().lower()
            if host:
                return host, req_path[:180]
    return None


def parse_ipv4_tcp_packet(raw: bytes) -> Optional[tuple[str, int, str, int, int, bytes]]:
    """Parse raw IPv4 TCP packet into (src_ip, src_port, dst_ip, dst_port, tcp_flags, payload)."""
    if len(raw) < 40:
        return None
    ver_ihl = raw[0]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(raw) < ihl + 20:
        return None
    proto = raw[9]
    if proto != 6:  # TCP only
        return None
    src_ip = socket.inet_ntoa(raw[12:16])
    dst_ip = socket.inet_ntoa(raw[16:20])
    tcp_hdr = raw[ihl : ihl + 20]
    src_port, dst_port, _seq, _ack, off_res, tcp_flags = struct.unpack("!HHIIBB", tcp_hdr[:14])
    tcp_hdr_len = (off_res >> 4) * 4
    if tcp_hdr_len < 20 or len(raw) < ihl + tcp_hdr_len:
        return None
    payload = raw[ihl + tcp_hdr_len :]
    return src_ip, src_port, dst_ip, dst_port, tcp_flags, payload


class PcapLiteWriter:
    """Thread-safe Wireshark-compatible libpcap (LINKTYPE_RAW) packet writer."""

    def __init__(self, path: Path, max_packets: int = 4096, max_bytes: int = 16 * 1024 * 1024) -> None:
        self.path = Path(path)
        self._max_packets = max_packets
        self._max_bytes = max_bytes
        self._lock = threading.Lock()
        self._fh: Any = None
        self._packets_written = 0
        self._bytes_written = 0

    @property
    def packets_written(self) -> int:
        return self._packets_written

    def open(self) -> bool:
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self._fh = self.path.open("wb")
                self._fh.write(_PCAP_GLOBAL_HEADER)
                self._fh.flush()
                self._bytes_written = len(_PCAP_GLOBAL_HEADER)
                return True
            except Exception:
                self._fh = None
                return False

    def write_packet(self, raw_ipv4: bytes, timestamp: Optional[float] = None) -> bool:
        if not raw_ipv4:
            return False
        with self._lock:
            if self._fh is None:
                return False
            if self._packets_written >= self._max_packets or self._bytes_written >= self._max_bytes:
                return False
            ts = time.time() if timestamp is None else timestamp
            ts_sec = int(ts)
            ts_usec = int((ts - ts_sec) * 1_000_000) % 1_000_000
            pkt_len = min(len(raw_ipv4), 65535)
            chunk = raw_ipv4[:pkt_len]
            rec_hdr = struct.pack("<IIII", ts_sec, ts_usec, pkt_len, len(raw_ipv4))
            try:
                self._fh.write(rec_hdr)
                self._fh.write(chunk)
                self._packets_written += 1
                self._bytes_written += len(rec_hdr) + pkt_len
                if self._packets_written % 16 == 0:
                    self._fh.flush()
                return True
            except Exception:
                return False

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                try:
                    self._fh.flush()
                    self._fh.close()
                except Exception:
                    pass
                self._fh = None


def _detect_primary_ipv4() -> str:
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("8.8.8.8", 80))
            ip = probe.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        finally:
            probe.close()
    except Exception:
        pass
    try:
        for addrs in psutil.net_if_addrs().values():
            for snic in addrs:
                if snic.family == socket.AF_INET and snic.address and not snic.address.startswith(("127.", "169.254.")):
                    return snic.address
    except Exception:
        pass
    return ""


class TlsSniPcapMonitor(BaseMonitor):
    """Captures TLS SNI hostnames, HTTP Host headers, and writes capture_lite.pcap."""

    def __init__(self, event_bus: EventBus, pcap_path: Optional[Path] = None) -> None:
        super().__init__("TlsSniPcapMonitor", event_bus)
        self._pcap_path = pcap_path
        self._writer: Optional[PcapLiteWriter] = None
        self._sock: Optional[socket.socket] = None
        self._lock = threading.Lock()
        self._seen_sni: set[tuple[str, str, int]] = set()
        self._seen_http: set[tuple[str, str, int]] = set()
        self._captured_sni: list[dict[str, Any]] = []
        self._allowlist = load_baseline_allowlist()
        self._active: bool = False

    def reload_allowlist(self) -> None:
        with self._lock:
            self._allowlist = load_baseline_allowlist()

    @property
    def is_active(self) -> bool:
        return self._active

    @property
    def pcap_path_str(self) -> str:
        if self._writer is not None and self._writer.packets_written > 0:
            return str(self._writer.path)
        return ""

    @property
    def packets_captured(self) -> int:
        return self._writer.packets_written if self._writer is not None else 0

    def get_captured_sni(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._captured_sni)

    def _on_stop_signal(self) -> None:
        sock = self._sock
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    def _run_loop(self) -> None:
        local_ip = _detect_primary_ipv4()
        if not local_ip:
            self._ready_event.set()
            return

        sock: Optional[socket.socket] = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            sock.bind((local_ip, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            sock.settimeout(0.35)
            self._sock = sock
            self._active = True
        except Exception as exc:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            self._active = False
            self._ready_event.set()
            self.event_bus.emit(
                EventCategory.NETWORK,
                Severity.INFO,
                "TLS_SNI_UNAVAILABLE",
                f"PCAP-Lite / TLS SNI capture skipped (requires elevated Admin raw socket): {exc}",
                target="TlsSniPcapMonitor",
            )
            return

        if self._pcap_path is not None:
            writer = PcapLiteWriter(self._pcap_path)
            if writer.open():
                self._writer = writer

        self._ready_event.set()
        self.event_bus.emit(
            EventCategory.NETWORK,
            Severity.INFO,
            "TLS_SNI_ARMED",
            f"PCAP-Lite / TLS SNI raw-socket capture armed on {local_ip}",
            target=str(self._pcap_path) if self._pcap_path else local_ip,
        )

        try:
            while not self._stop_event.is_set():
                try:
                    raw_pkt, _addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break

                parsed = parse_ipv4_tcp_packet(raw_pkt)
                if parsed is None:
                    continue
                src_ip, src_port, dst_ip, dst_port, tcp_flags, payload = parsed
                if dst_ip.startswith("127.") or src_ip.startswith("127."):
                    continue

                is_syn = bool(tcp_flags & 0x02) and not bool(tcp_flags & 0x10)
                interesting = is_syn

                if payload:
                    sni = parse_tls_client_hello_sni(payload)
                    if sni:
                        if self._allowlist.is_ignored_domain(sni):
                            continue
                        interesting = True
                        key = (sni, dst_ip, dst_port)
                        if key not in self._seen_sni:
                            self._seen_sni.add(key)
                            rec = {
                                "sni": sni,
                                "remote_ip": dst_ip,
                                "remote_port": dst_port,
                                "protocol": "TLS",
                            }
                            with self._lock:
                                self._captured_sni.append(rec)
                            self.event_bus.emit(
                                EventCategory.NETWORK,
                                Severity.MEDIUM,
                                "TLS_SNI_CAPTURED",
                                f"TLS SNI captured: {sni} -> {dst_ip}:{dst_port}",
                                target=f"{sni} ({dst_ip}:{dst_port})",
                                details={
                                    "sni": sni,
                                    "domain": sni,
                                    "remote_ip": dst_ip,
                                    "remote_port": dst_port,
                                    "src_port": src_port,
                                    "protocol": "TLS",
                                },
                            )
                    else:
                        http_info = parse_http_host_header(payload)
                        if http_info is not None:
                            host, req_path = http_info
                            if self._allowlist.is_ignored_domain(host):
                                continue
                            interesting = True
                            hkey = (host, dst_ip, dst_port)
                            if hkey not in self._seen_http:
                                self._seen_http.add(hkey)
                                rec = {
                                    "sni": host,
                                    "remote_ip": dst_ip,
                                    "remote_port": dst_port,
                                    "protocol": "HTTP",
                                    "path": req_path,
                                }
                                with self._lock:
                                    self._captured_sni.append(rec)
                                self.event_bus.emit(
                                    EventCategory.NETWORK,
                                    Severity.MEDIUM,
                                    "HTTP_HOST_CAPTURED",
                                    f"HTTP Host captured: {host}{req_path} -> {dst_ip}:{dst_port}",
                                    target=f"{host} ({dst_ip}:{dst_port})",
                                    details={
                                        "host": host,
                                        "domain": host,
                                        "path": req_path,
                                        "remote_ip": dst_ip,
                                        "remote_port": dst_port,
                                        "src_port": src_port,
                                        "protocol": "HTTP",
                                    },
                                )

                if interesting and self._writer is not None:
                    self._writer.write_packet(raw_pkt)
        finally:
            try:
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
            self._sock = None
            self._active = False
            if self._writer is not None:
                self._writer.close()
