"""Central orchestration controller for VoidBox behavioral analysis sessions."""

from __future__ import annotations

import atexit
import hashlib
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from voidbox.core.event_bus import EventBus, utc_now_iso
from voidbox.core.exporter import build_compact_ai_prompt, export_session_reports, resolve_export_roots
from voidbox.core.heuristics import HeuristicEngine, is_benign_browser_process
from voidbox.core.models import (
    EventCategory,
    HeuristicRule,
    KillSwitchRecord,
    MemoryDumpResult,
    ProcessInfo,
    SessionSummary,
    Severity,
    SystemDiff,
    SystemSnapshot,
    TamperAction,
    TargetConfig,
    TargetMetadata,
    TargetMode,
)
from voidbox.core.paths import (
    get_app_dir,
    get_meipass_dir,
    get_own_process_name,
    get_own_process_pids,
    get_writable_data_dir,
)
from voidbox.core.quarantine import QuarantineManager
from voidbox.core.snapshot import capture_system_snapshot, compute_system_diff
from voidbox.core.target_launcher import (
    build_launch_command,
    build_target_metadata,
    launch_suspended_in_job,
)
from voidbox.core.yara_engine import YaraEngine
from voidbox.core.zip_guard import inspect_zip_bomb
from voidbox.core.win32_native import (
    JobObjectManager,
    close_handle,
    harden_current_process_dacl,
    is_admin,
    is_windows_sandbox,
    resume_process,
    resume_thread,
    suspend_process,
    terminate_process,
)
from voidbox.monitors.clipboard_monitor import ClipboardMonitor
from voidbox.monitors.fake_net import FakeNetSimulator
from voidbox.monitors.file_monitor import FileMonitor
from voidbox.monitors.memory_evasion import EvasionAndEventLogMonitor, MemoryStringsDumper
from voidbox.monitors.network_monitor import FirewallController, NetworkAndDnsMonitor
from voidbox.monitors.persistence_monitor import PersistenceMonitor
from voidbox.monitors.process_monitor import ProcessMonitor
from voidbox.monitors.registry_monitor import RegistryMonitor
from voidbox.monitors.self_protect import SelfProtectWatchdog, remediate_sabotaged_policies
from voidbox.monitors.tls_sni_monitor import TlsSniPcapMonitor


class AnalysisController:
    """Coordinates armed pre-launch hooks, monitors, heuristics, kill-switch, and report exports."""

    def __init__(self) -> None:
        self.event_bus = EventBus()
        self.heuristics = HeuristicEngine(self.event_bus)
        self.firewall = FirewallController()
        self.memory_dumper = MemoryStringsDumper()
        self.yara_engine = YaraEngine()

        self._lock = threading.RLock()
        self._stop_signal = threading.Event()
        self._stopped_event = threading.Event()
        self._stopped_event.set()

        self._running: bool = False
        self._stopping: bool = False
        self._frozen: bool = False
        self._tamper_handled: bool = False

        self._session_id: str = ""
        self._started_iso: str = ""
        self._ended_iso: str = ""
        self._start_perf: float = 0.0
        self._duration_ms: float = 0.0
        self._root_pid: Optional[int] = None
        self._timeout_deadline_perf: Optional[float] = None
        self._timeout_total_seconds: int = 0

        self._config: Optional[TargetConfig] = None
        self._metadata: Optional[TargetMetadata] = None
        self._export_roots: list[Path] = resolve_export_roots()
        self._session_dirs: list[Path] = []
        self._export_paths: list[str] = []

        self._before_snapshot: Optional[SystemSnapshot] = None
        self._system_diff: Optional[SystemDiff] = None
        self._memory_dumps: list[MemoryDumpResult] = []
        self._yara_matches: list[dict[str, Any]] = []
        self._yara_seen_keys: set[tuple[str, str, str]] = set()
        self._yara_scanned_files: set[str] = set()
        self._yara_scanned_hashes: set[str] = set()
        self._drop_threads: list[threading.Thread] = []
        self._kill_switch: KillSwitchRecord = KillSwitchRecord()
        self._last_summary: Optional[SessionSummary] = None

        self._job_mgr: Optional[JobObjectManager] = None
        self._process_mon: Optional[ProcessMonitor] = None
        self._file_mon: Optional[FileMonitor] = None
        self._registry_mon: Optional[RegistryMonitor] = None
        self._network_mon: Optional[NetworkAndDnsMonitor] = None
        self._tls_mon: Optional[TlsSniPcapMonitor] = None
        self._clipboard_mon: Optional[ClipboardMonitor] = None
        self._persistence_mon: Optional[PersistenceMonitor] = None
        self._fake_net_mon: Optional[FakeNetSimulator] = None
        self._quarantine: Optional[QuarantineManager] = None
        self._evasion_mon: Optional[EvasionAndEventLogMonitor] = None
        self._self_protect: Optional[SelfProtectWatchdog] = None
        self._timeout_thread: Optional[threading.Thread] = None

        self._is_admin = is_admin()
        self._is_sandbox = is_windows_sandbox()
        atexit.register(self.cleanup_on_exit)

    def cleanup_on_exit(self) -> None:
        """Guarantee session firewall rules, processes, and handles are cleaned up on exit."""
        try:
            if self._running:
                self.stop_session(terminate_target=True, reason="Application exiting")
            else:
                self.firewall.cleanup_session_rules()
        except Exception:
            pass

    def get_rules_catalog(self) -> list[HeuristicRule]:
        return self.heuristics.get_rules_catalog()

    def reload_yara_and_rules(self) -> tuple[int, int]:
        """Reload YARA signatures, external community rules, and allowlist.json across active monitors."""
        yara_count = self.yara_engine.reload()
        custom_count = self.heuristics.reload_rules_and_allowlist()
        if self._file_mon is not None:
            self._file_mon.reload_allowlist()
        if self._tls_mon is not None:
            self._tls_mon.reload_allowlist()
        return yara_count, custom_count

    def get_blacklist(self) -> list[dict[str, str]]:
        return self.firewall.get_blacklist()

    def get_report_dirs(self) -> list[str]:
        with self._lock:
            if self._session_dirs:
                return [str(p) for p in self._session_dirs]
            roots = resolve_export_roots(self._config.custom_export_dir if self._config else "")
            return [str(p) for p in roots]

    def block_ip(self, ip: str, reason: str = "") -> tuple[bool, str]:
        conns = self._network_mon.get_connections() if self._network_mon else None
        ok, msg = self.firewall.block_ip(ip, reason=reason, active_conns=conns)
        if self._network_mon is not None:
            self._network_mon.mark_ip_blocked(ip)
        self.event_bus.emit(
            EventCategory.NETWORK,
            Severity.HIGH if ok else Severity.MEDIUM,
            "NET_IP_BLOCKED",
            msg,
            target=ip,
            details={"ip": ip, "reason": reason, "firewall_ok": ok},
        )
        return ok, msg

    def unblock_ip(self, ip: str) -> tuple[bool, str]:
        ok, msg = self.firewall.unblock_ip(ip)
        self.event_bus.emit(
            EventCategory.NETWORK,
            Severity.INFO,
            "NET_IP_UNBLOCKED",
            msg,
            target=ip,
            details={"ip": ip, "firewall_ok": ok},
        )
        return ok, msg

    def clear_all_firewall_rules(self) -> tuple[bool, str]:
        ok, msg = self.firewall.clear_all_voidbox_rules()
        self.event_bus.emit(
            EventCategory.NETWORK,
            Severity.INFO,
            "NET_RULES_CLEARED",
            msg,
            target="VoidBox_Block_*",
            details={"firewall_ok": ok},
        )
        return ok, msg

    def start_session(self, config: TargetConfig) -> tuple[bool, str]:
        """Arm all monitors, snapshots, and firewall hooks BEFORE resuming the target at t=0ms."""
        with self._lock:
            if self._running or self._stopping:
                return False, "An analysis session is already running or stopping."

            try:
                metadata = build_target_metadata(config)
                _, _, primary_exe = build_launch_command(config)
            except Exception as exc:
                return False, str(exc)

            self._running = True
            self._stopping = False
            self._frozen = False
            self._tamper_handled = False
            self._stop_signal.clear()
            self._stopped_event.clear()

            session_id = f"voidbox_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:4]}"
            self._session_id = session_id
            self._started_iso = utc_now_iso()
            self._ended_iso = ""
            self._duration_ms = 0.0
            self._config = config
            self._metadata = metadata
            self._system_diff = None
            self._memory_dumps = []
            self._yara_matches = []
            self._yara_seen_keys = set()
            self._yara_scanned_files = set()
            self._yara_scanned_hashes = set()
            self._drop_threads = []
            self._kill_switch = KillSwitchRecord()
            self._export_paths = []
            self._last_summary = None

            self.event_bus.reset()
            self.heuristics.reset()
            self.event_bus.subscribe(self.heuristics.evaluate_event)
            self.event_bus.subscribe(self._on_protection_event)

            self._export_roots = resolve_export_roots(config.custom_export_dir)
            self._session_dirs = [root / session_id for root in self._export_roots]
            log_paths: list[str] = []
            for sdir in self._session_dirs:
                try:
                    sdir.mkdir(parents=True, exist_ok=True)
                    log_paths.append(str(sdir / "events.jsonl"))
                except Exception:
                    continue
            opened_logs = self.event_bus.attach_log_files(log_paths)

        self.event_bus.emit(
            EventCategory.SYSTEM,
            Severity.INFO,
            "SESSION_INIT",
            f"Session {session_id} initialized (tamper-resistant streams: {len(opened_logs)})",
            target=metadata.display_name,
            elapsed_ms=0.0,
        )

        hard_ok, hard_msg = harden_current_process_dacl()
        self.event_bus.emit(
            EventCategory.SELF_PROTECT,
            Severity.GOOD if hard_ok else Severity.LOW,
            "SELF_HARDEN",
            hard_msg,
            elapsed_ms=0.0,
        )

        self.heuristics.evaluate_metadata(metadata)

        extra_dirs: list[str] = []
        if config.mode == TargetMode.FILE and config.file_path.strip():
            try:
                extra_dirs.append(str(Path(config.file_path.strip()).resolve().parent))
            except Exception:
                pass
        if config.working_dir.strip():
            extra_dirs.append(config.working_dir.strip())

        self._before_snapshot = capture_system_snapshot(extra_dirs=extra_dirs)

        if config.strict_sandbox_net_lockdown:
            ok_lock, msg_lock = self.firewall.enable_strict_outbound_lockdown()
            self.event_bus.emit(
                EventCategory.NETWORK,
                Severity.HIGH if ok_lock else Severity.LOW,
                "NET_LOCKDOWN",
                msg_lock,
                target="VoidBox_Block_Lockdown",
                elapsed_ms=0.0,
            )

        if config.block_outbound_on_start and primary_exe:
            ok_blk, msg_blk = self.firewall.block_executable_outbound(primary_exe)
            self.event_bus.emit(
                EventCategory.NETWORK,
                Severity.HIGH if ok_blk else Severity.LOW,
                "NET_PREBLOCK_EXE",
                msg_blk,
                target=primary_exe,
                elapsed_ms=0.0,
            )

        meipass = get_meipass_dir()
        protect_dirs = [str(get_app_dir())] + [str(d) for d in self._session_dirs]
        exclude_prefixes = [str(get_writable_data_dir())]
        if meipass is not None:
            protect_dirs.append(str(meipass))
            exclude_prefixes.append(str(meipass))

        try:
            self._job_mgr = JobObjectManager()
            self._process_mon = ProcessMonitor(
                self.event_bus,
                self._job_mgr,
                ignore_pids=get_own_process_pids(),
                on_new_process=self._on_new_child_process,
                on_all_exited=self._on_all_targets_exited,
            )
            self._file_mon = FileMonitor(
                self.event_bus,
                extra_dirs=extra_dirs,
                exclude_prefixes=exclude_prefixes,
                protect_dirs=protect_dirs,
                on_dropped_file=self._on_dropped_file,
            )
            self._registry_mon = RegistryMonitor(self.event_bus)
            self._persistence_mon = PersistenceMonitor(self.event_bus)
            self._quarantine = (
                QuarantineManager(self._session_dirs)
                if config.quarantine_dropped_files and self._session_dirs
                else None
            )
            self._fake_net_mon = FakeNetSimulator(self.event_bus) if config.fake_net_enabled else None
            self._network_mon = NetworkAndDnsMonitor(
                self.event_bus,
                get_tracked_pids=self._process_mon.get_tracked_pids,
                firewall=self.firewall,
                get_process_name=self._lookup_process_name,
            )
            pcap_file = (self._session_dirs[0] / "capture_lite.pcap") if self._session_dirs else None
            self._tls_mon = TlsSniPcapMonitor(self.event_bus, pcap_path=pcap_file)
            self._clipboard_mon = ClipboardMonitor(
                self.event_bus,
                get_tracked_pids=self._process_mon.get_tracked_pids,
                get_process_name=self._lookup_process_name,
                own_pids=get_own_process_pids(),
            )
            self._evasion_mon = EvasionAndEventLogMonitor(
                self.event_bus,
                get_processes=self._process_mon.get_processes,
            )
            self._self_protect = SelfProtectWatchdog(
                self.event_bus,
                get_tracked_pids=self._process_mon.get_tracked_pids,
                protect_dirs=protect_dirs,
                on_tamper=self._handle_tamper_trigger,
                own_pids=get_own_process_pids(),
                own_process_name=get_own_process_name(),
            )
            self._self_protect.set_enabled(config.self_protect_enabled)

            monitors = [
                self._process_mon,
                self._file_mon,
                self._registry_mon,
                self._persistence_mon,
                self._network_mon,
                self._tls_mon,
                self._clipboard_mon,
                self._evasion_mon,
                self._self_protect,
            ]
            if self._fake_net_mon is not None:
                monitors.append(self._fake_net_mon)
            for mon in monitors:
                mon.start()
            for mon in monitors:
                mon.wait_ready(timeout=3.0)

            extra_env: dict[str, str] = {}
            if self._is_sandbox and config.sandbox_cloak_enabled:
                extra_env.update(
                    {
                        "USERNAME": "Alex",
                        "USERDOMAIN": "DESKTOP-7R4K92P",
                        "USERDOMAIN_ROAMINGPROFILE": "DESKTOP-7R4K92P",
                        "COMPUTERNAME": "DESKTOP-7R4K92P",
                    }
                )
            if self._fake_net_mon is not None and self._fake_net_mon.proxy_url:
                purl = self._fake_net_mon.proxy_url
                extra_env.update(
                    {
                        "HTTP_PROXY": purl,
                        "HTTPS_PROXY": purl,
                        "http_proxy": purl,
                        "https_proxy": purl,
                    }
                )

            pid, h_proc, h_thread, launched_exe = launch_suspended_in_job(
                config,
                self._job_mgr,
                extra_env=extra_env or None,
            )
            try:
                self._root_pid = pid
                self._process_mon.register_root_pid(
                    pid,
                    name=Path(launched_exe).name,
                    exe_path=launched_exe,
                    cmdline=metadata.command_line,
                )

                self._start_perf = time.perf_counter()
                self.event_bus.set_start_time(self._start_perf)
                self.heuristics.set_initial_running_good(
                    elapsed_ms=0.0,
                    reason="Target started under pre-armed hooks with no suspicious behavior",
                )

                resume_thread(h_thread)
            finally:
                close_handle(h_thread)
                close_handle(h_proc)

            self.event_bus.emit(
                EventCategory.SYSTEM,
                Severity.INFO,
                "TARGET_RESUMED",
                f"Target PID {pid} ({Path(launched_exe).name}) resumed under armed monitors",
                pid=pid,
                process_name=Path(launched_exe).name,
                target=launched_exe,
                elapsed_ms=0.0,
            )

            if config.timeout_seconds > 0:
                with self._lock:
                    self._timeout_total_seconds = int(config.timeout_seconds)
                    self._timeout_deadline_perf = self._start_perf + float(self._timeout_total_seconds)
                self._timeout_thread = threading.Thread(
                    target=self._timeout_worker,
                    name="VoidBox-Timeout",
                    daemon=True,
                )
                self._timeout_thread.start()
            else:
                with self._lock:
                    self._timeout_total_seconds = 0
                    self._timeout_deadline_perf = None

            if config.mode == TargetMode.FILE and config.file_path.strip():
                self._scan_dropped_file_yara(config.file_path.strip())
                if config.zip_bomb_guard_enabled:
                    zb = inspect_zip_bomb(config.file_path.strip())
                    if zb is not None:
                        self.event_bus.emit(
                            EventCategory.FILE,
                            Severity.HIGH,
                            "ZIP_BOMB_SUSPECTED",
                            f"Potential zip bomb detected ({zb['summary']})",
                            target=config.file_path.strip(),
                            details=zb,
                        )

            return True, f"Session {session_id} started (Root PID {pid})."
        except Exception as exc:
            self._cleanup_failed_start()
            return False, f"Failed to launch target: {exc}"

    def _cleanup_failed_start(self) -> None:
        self._stop_monitors()
        try:
            self.firewall.cleanup_session_rules()
        except Exception:
            pass
        if self._job_mgr is not None:
            try:
                self._job_mgr.terminate_all(1)
                self._job_mgr.close()
            except Exception:
                pass
            self._job_mgr = None
        self.event_bus.unsubscribe(self._on_protection_event)
        self.event_bus.unsubscribe(self.heuristics.evaluate_event)
        self.event_bus.close_log_files()
        with self._lock:
            self._running = False
            self._stopping = False
            self._stopped_event.set()

    def _lookup_process_name(self, pid: int) -> str:
        if self._process_mon is None:
            return ""
        for proc in self._process_mon.get_processes():
            if proc.pid == pid:
                return proc.name
        return ""

    def _on_new_child_process(self, proc_info: ProcessInfo) -> None:
        cfg = self._config
        if cfg and cfg.block_outbound_on_start and proc_info.exe_path:
            ok, msg = self.firewall.block_executable_outbound(proc_info.exe_path)
            self.event_bus.emit(
                EventCategory.NETWORK,
                Severity.HIGH if ok else Severity.LOW,
                "NET_AUTO_BLOCK_CHILD",
                msg,
                pid=proc_info.pid,
                process_name=proc_info.name,
                target=proc_info.exe_path,
            )

    def _on_all_targets_exited(self) -> None:
        with self._lock:
            if not self._running or self._stopping or self._frozen or self._tamper_handled:
                return
            procs = self._process_mon.get_processes() if self._process_mon else []
            elapsed_ms = self.event_bus.elapsed_ms()
            meta = self._metadata
            pe_info = meta.pe_info if meta is not None else {}

            silent_evasion = False
            if (
                len(procs) == 1
                and elapsed_ms < 2500.0
                and pe_info.get("is_pe")
                and pe_info.get("subsystem") == "GUI"
                and not pe_info.get("has_authenticode_sig")
                and (
                    self._is_sandbox
                    or pe_info.get("packed_warning")
                    or bool(pe_info.get("anti_vm_indicators"))
                )
            ):
                conns = self._network_mon.get_connections() if self._network_mon else []
                dns_q = self._network_mon.get_dns_queries() if self._network_mon else []
                has_io = any(
                    ev.category in (EventCategory.FILE, EventCategory.REGISTRY)
                    for ev in self.event_bus.get_all_events()
                )
                if not conns and not dns_q and not has_io:
                    silent_evasion = True
                    self.event_bus.emit(
                        EventCategory.EVASION,
                        Severity.HIGH,
                        "SILENT_SANDBOX_EXIT",
                        (
                            f"Unsigned GUI binary exited silently in {elapsed_ms:.0f} ms with no file/network/registry "
                            "activity - likely detected Sandbox/VM and aborted"
                        ),
                        pid=procs[0].pid,
                        process_name=procs[0].name,
                        target=procs[0].exe_path or procs[0].name,
                    )

            if not silent_evasion and procs and all(p.exit_code in (0, None) and p.status != "killed" for p in procs):
                self.event_bus.emit(
                    EventCategory.SYSTEM,
                    Severity.GOOD,
                    "TARGET_CLEAN_EXIT",
                    "All target processes exited cleanly",
                )
        self._schedule_auto_finalize(delay=0.35, reason="All target processes exited", terminate_target=False)

    def _timeout_worker(self) -> None:
        while not self._stop_signal.is_set():
            with self._lock:
                if not self._running or self._stopping:
                    return
                deadline = self._timeout_deadline_perf
                total_secs = self._timeout_total_seconds
            if deadline is None:
                return
            remaining = deadline - time.perf_counter()
            if remaining <= 0.0:
                break
            if self._stop_signal.wait(timeout=min(0.5, remaining)):
                return

        with self._lock:
            if not self._running or self._stopping:
                return
            total_secs = self._timeout_total_seconds
        self.event_bus.emit(
            EventCategory.SYSTEM,
            Severity.INFO,
            "SESSION_TIMEOUT",
            f"Session timeout reached ({total_secs}s); finalizing telemetry",
        )
        self.stop_session(terminate_target=True, reason=f"Session timeout reached ({total_secs}s)")

    def extend_timeout(self, delta_seconds: int) -> tuple[bool, str]:
        """Extend the active session's timeout deadline live by delta_seconds."""
        delta = int(delta_seconds)
        if delta <= 0:
            return False, "Timeout extension must be positive."
        with self._lock:
            if not self._running or self._stopping:
                return False, "No active session running."
            if self._timeout_deadline_perf is None:
                return False, "Session timeout is already set to Unlimited."
            now = time.perf_counter()
            base = max(now, self._timeout_deadline_perf)
            self._timeout_deadline_perf = base + float(delta)
            self._timeout_total_seconds += delta
            if self._config is not None:
                self._config.timeout_seconds = self._timeout_total_seconds
            remaining = max(0.0, self._timeout_deadline_perf - now)

        label = f"{delta // 60}m" if delta >= 60 and delta % 60 == 0 else f"{delta}s"
        msg = f"Extended session timeout by +{label} ({int(round(remaining))}s remaining)"
        self.event_bus.emit(
            EventCategory.SYSTEM,
            Severity.INFO,
            "SESSION_TIMEOUT_EXTENDED",
            msg,
            details={"delta_seconds": delta, "remaining_seconds": round(remaining, 1)},
        )
        return True, msg

    def _schedule_auto_finalize(self, delay: float, reason: str, terminate_target: bool) -> None:
        def _worker() -> None:
            if delay > 0:
                self._stop_signal.wait(timeout=delay)
            with self._lock:
                if not self._running or self._stopping:
                    return
            self.stop_session(terminate_target=terminate_target, reason=reason)

        threading.Thread(target=_worker, name="VoidBox-AutoFinalize", daemon=True).start()

    def freeze_target(self) -> tuple[bool, str]:
        with self._lock:
            if not self._running or self._process_mon is None:
                return False, "No active session running."
            pids = sorted(self._process_mon.get_active_pids())
            if not pids and self._job_mgr is not None:
                pids = self._job_mgr.get_pids()
        if not pids:
            return False, "No active target PIDs to freeze."

        frozen_count = 0
        for pid in pids:
            if self._process_mon is not None and not self._process_mon.is_safe_to_control(pid):
                continue
            if suspend_process(pid):
                frozen_count += 1
        if frozen_count > 0:
            with self._lock:
                self._frozen = True
                if self._process_mon is not None:
                    self._process_mon.mark_all_frozen()
            self.event_bus.emit(
                EventCategory.PROCESS,
                Severity.MEDIUM,
                "TARGET_FROZEN",
                f"Suspended {frozen_count} active target process(es): {pids}",
                details={"pids": pids},
            )
            return True, f"Froze {frozen_count} target process(es)."
        return False, "Could not suspend target process(es)."

    def resume_target(self) -> tuple[bool, str]:
        with self._lock:
            if not self._running or self._process_mon is None:
                return False, "No active session running."
            pids = sorted(self._process_mon.get_active_pids())
            if not pids and self._job_mgr is not None:
                pids = self._job_mgr.get_pids()
        if not pids:
            return False, "No suspended target PIDs to resume."

        resumed_count = 0
        for pid in pids:
            if self._process_mon is not None and not self._process_mon.is_safe_to_control(pid):
                continue
            if resume_process(pid):
                resumed_count += 1
        if resumed_count > 0:
            with self._lock:
                self._frozen = False
                if self._process_mon is not None:
                    self._process_mon.mark_all_resumed()
            self.event_bus.emit(
                EventCategory.PROCESS,
                Severity.INFO,
                "TARGET_RESUMED_MANUAL",
                f"Resumed {resumed_count} target process(es): {pids}",
                details={"pids": pids},
            )
            return True, f"Resumed {resumed_count} target process(es)."
        return False, "Could not resume target process(es)."

    def force_kill_target(self) -> tuple[bool, str]:
        with self._lock:
            if not self._running:
                return False, "No active session running."
        killed = self._terminate_all_targets()
        if self._process_mon is not None:
            self._process_mon.mark_all_killed()
        with self._lock:
            self._frozen = False
        self.event_bus.emit(
            EventCategory.PROCESS,
            Severity.HIGH,
            "TARGET_FORCE_KILLED",
            f"Force-killed target Job Object tree (terminated={killed})",
        )
        self._schedule_auto_finalize(delay=0.25, reason="Force-killed by user", terminate_target=False)
        return True, "Force-killed target process tree."

    def _terminate_all_targets(self) -> bool:
        ok_job = False
        if self._job_mgr is not None:
            try:
                ok_job = self._job_mgr.terminate_all(1)
            except Exception:
                ok_job = False
        if self._process_mon is not None:
            for pid in list(self._process_mon.get_active_pids()):
                if self._process_mon.is_safe_to_control(pid):
                    terminate_process(pid, 1)
        return ok_job

    def dump_memory_now(self) -> list[MemoryDumpResult]:
        if self._process_mon is None:
            return list(self._memory_dumps)
        root_pid = self._root_pid
        procs = [
            p
            for p in self._process_mon.get_processes()
            if p.pid == root_pid or not is_benign_browser_process(p.name, p.exe_path)
        ]
        elapsed = self.event_bus.elapsed_ms()
        results = self.memory_dumper.dump_all(procs, elapsed_ms=elapsed)

        with self._lock:
            self._memory_dumps = list(results)

        for dump in results:
            if dump.error and dump.bytes_scanned == 0:
                continue
            ioc_total = (
                len(dump.urls)
                + len(dump.ips)
                + len(dump.webhooks)
                + len(dump.commands)
                + len(dump.suspicious_apis)
                + len(dump.evasion_strings)
            )
            sev = Severity.HIGH if (dump.webhooks or dump.evasion_strings) else Severity.INFO
            self.event_bus.emit(
                EventCategory.MEMORY,
                sev,
                "MEMORY_DUMP",
                f"Scanned {dump.bytes_scanned:,} bytes in {dump.process_name or dump.pid} ({ioc_total} classified IOCs)",
                pid=dump.pid,
                process_name=dump.process_name,
                target=f"PID {dump.pid}",
                details={
                    "urls": dump.urls,
                    "ips": dump.ips,
                    "webhooks": dump.webhooks,
                    "commands": dump.commands,
                    "registry_paths": dump.registry_paths,
                    "file_paths": dump.file_paths,
                    "suspicious_apis": dump.suspicious_apis,
                    "evasion_strings": dump.evasion_strings,
                },
            )
            if self._evasion_mon is not None:
                self._evasion_mon.inspect_memory_for_evasion(dump)

            # Run YARA signatures across extracted memory indicators
            mem_blob_parts = (
                dump.urls
                + dump.webhooks
                + dump.commands
                + dump.registry_paths
                + dump.file_paths
                + dump.suspicious_apis
                + dump.evasion_strings
            )
            if mem_blob_parts and self.yara_engine.rule_count > 0:
                blob = "\n".join(mem_blob_parts).encode("utf-8", errors="ignore")
                y_matches = self.yara_engine.scan_bytes(
                    blob,
                    target=f"PID {dump.pid} ({dump.process_name or 'process'})",
                    source_type="memory",
                )
                self._record_yara_matches(y_matches, pid=dump.pid, process_name=dump.process_name)

        return results

    def _record_yara_matches(
        self,
        matches: list[Any],
        pid: Optional[int] = None,
        process_name: str = "",
    ) -> None:
        for ym in matches:
            key = (ym.rule_name, ym.source_type, ym.target)
            with self._lock:
                if key in self._yara_seen_keys:
                    continue
                self._yara_seen_keys.add(key)
                ym_dict = ym.to_dict()
                self._yara_matches.append(ym_dict)
            sev = Severity.CRITICAL if ym.severity == "CRITICAL" else (Severity.HIGH if ym.severity == "HIGH" else Severity.MEDIUM)
            self.event_bus.emit(
                EventCategory.MEMORY,
                sev,
                "YARA_MATCH",
                f"YARA [{ym.source_type}] matched {ym.rule_name} ({ym.mitre_id or ym.namespace}) on {ym.target}",
                pid=pid,
                process_name=process_name,
                target=ym.target,
                details=ym_dict,
            )

    def _register_drop_thread(self, th: threading.Thread) -> None:
        with self._lock:
            self._drop_threads = [t for t in self._drop_threads if t.is_alive()]
            if len(self._drop_threads) < 64:
                self._drop_threads.append(th)

    def _join_drop_threads(self, timeout_s: float = 1.2) -> None:
        with self._lock:
            pending = list(self._drop_threads)
        deadline = time.perf_counter() + timeout_s
        for th in pending:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                break
            if th.is_alive():
                th.join(timeout=min(0.4, rem))

    def _scan_bytes_yara_dedup(self, data: bytes, file_path: str) -> None:
        if not data or self.yara_engine.rule_count <= 0:
            return
        sha = hashlib.sha256(data).hexdigest().lower()
        with self._lock:
            if sha in self._yara_scanned_hashes or len(self._yara_scanned_hashes) >= 128:
                return
            self._yara_scanned_hashes.add(sha)
        matches = self.yara_engine.scan_bytes(data, target=file_path, source_type="file")
        if matches:
            self._record_yara_matches(matches)

    def _on_dropped_file(self, file_path: str) -> None:
        """Handle dropped executables/scripts in one shared-read pass: Quarantine + content-SHA256 YARA scan."""
        if not file_path:
            return
        qm = self._quarantine

        def _drop_worker() -> None:
            try:
                raw_bytes = b""
                if qm is not None:
                    rec, raw_bytes = qm.capture_file_with_bytes(
                        file_path,
                        elapsed_ms=self.event_bus.elapsed_ms(),
                    )
                    if rec is not None and not self._stopping:
                        self.event_bus.emit(
                            EventCategory.FILE,
                            Severity.MEDIUM,
                            "FILE_QUARANTINED",
                            f"Quarantined dropped file: {rec['quarantine_name']} ({rec['size_bytes']} bytes)",
                            target=rec["original_path"],
                            details=rec,
                        )
                if raw_bytes:
                    self._scan_bytes_yara_dedup(raw_bytes, file_path)
                else:
                    self._scan_dropped_file_yara(file_path, sync=True)
            except Exception:
                pass

        th = threading.Thread(target=_drop_worker, name="VoidBox-DropWorker", daemon=True)
        self._register_drop_thread(th)
        th.start()

    def _scan_dropped_file_yara(self, file_path: str, sync: bool = False) -> None:
        if self.yara_engine.rule_count <= 0 or not file_path:
            return

        def _worker() -> None:
            try:
                p = Path(file_path)
                data: Optional[bytes] = None
                for delay in (0.0, 0.04, 0.1, 0.2):
                    if delay > 0.0:
                        time.sleep(delay)
                    try:
                        from voidbox.core.win32_native import read_shared_file_bytes

                        data = read_shared_file_bytes(str(p), max_bytes=8 * 1024 * 1024)
                    except Exception:
                        data = None
                    if data is None and p.is_file():
                        try:
                            with p.open("rb") as fh:
                                data = fh.read(8 * 1024 * 1024)
                        except Exception:
                            data = None
                    if data:
                        break
                if data:
                    self._scan_bytes_yara_dedup(data, str(p))
            except Exception:
                pass

        if sync:
            _worker()
        else:
            th = threading.Thread(target=_worker, name="VoidBox-YaraScan", daemon=True)
            self._register_drop_thread(th)
            th.start()

    def _on_protection_event(self, event: Any) -> None:
        """Enforce SandboxShare flood protection and opt-in Auto-Kill rules."""
        with self._lock:
            if not self._running or self._stopping or self._tamper_handled:
                return
            cfg = self._config
        if cfg is None:
            return

        action_up = str(getattr(event, "action", "") or "").upper()
        cat = getattr(event, "category", None)
        target_low = str(getattr(event, "target", "") or "").lower()

        if cat == EventCategory.FILE and action_up in ("FILE_BURST", "RANSOMWARE_BURST"):
            is_share_flood = "sandboxshare" in target_low
            if (is_share_flood and cfg.self_protect_enabled) or cfg.auto_kill_on_ransomware:
                reason = (
                    f"SandboxShare flood guard triggered: {event.summary}"
                    if is_share_flood
                    else f"Auto-Kill (Ransomware/File Burst): {event.summary}"
                )
                threading.Thread(
                    target=self._handle_tamper_trigger,
                    args=(reason, getattr(event, "pid", None)),
                    name="VoidBox-AutoKill",
                    daemon=True,
                ).start()
                return

        if cfg.auto_kill_on_malicious and cat == EventCategory.VERDICT:
            details = getattr(event, "details", {}) or {}
            to_status = str(details.get("to_status") or "").upper()
            if to_status == "DANGEROUS":
                reason = f"Auto-Kill (Malicious Verdict reached): {event.summary}"
                threading.Thread(
                    target=self._handle_tamper_trigger,
                    args=(reason, getattr(event, "pid", None)),
                    name="VoidBox-AutoKill",
                    daemon=True,
                ).start()

    def _handle_tamper_trigger(self, reason: str, offending_pid: Optional[int]) -> None:
        with self._lock:
            if self._tamper_handled or not self._running:
                return
            self._tamper_handled = True
            cfg = self._config
            action_pref = cfg.tamper_action if cfg else TamperAction.FREEZE_DUMP_KILL

        elapsed_now = round(self.event_bus.elapsed_ms(), 2)

        # Step 1: Freeze all target processes immediately (respecting PID-reuse guard)
        if self._process_mon is not None:
            for pid in sorted(self._process_mon.get_active_pids()):
                if self._process_mon.is_safe_to_control(pid):
                    suspend_process(pid)
            self._process_mon.mark_all_frozen()
        with self._lock:
            self._frozen = True

        # Step 2: Emergency memory dump while frozen
        if action_pref != TamperAction.FORCE_KILL:
            try:
                self.dump_memory_now()
            except Exception:
                pass

        # Step 3: Kill or hold frozen according to configured TamperAction
        if action_pref == TamperAction.FREEZE_ONLY:
            action_taken = "FREEZE_AND_DUMP"
        else:
            self._terminate_all_targets()
            if self._process_mon is not None:
                self._process_mon.mark_all_killed()
            with self._lock:
                self._frozen = False
            action_taken = "FREEZE_DUMP_AND_KILL" if action_pref == TamperAction.FREEZE_DUMP_KILL else "FORCE_KILL"

        # Step 4: Auto-remediate sabotaged policies (DisableTaskMgr / RegistryTools / CMD)
        remediated = remediate_sabotaged_policies()

        ks_record = KillSwitchRecord(
            triggered=True,
            elapsed_ms=elapsed_now,
            timestamp_iso=utc_now_iso(),
            reason=reason,
            offending_pid=offending_pid,
            action_taken=action_taken,
            remediated_policies=remediated,
        )
        with self._lock:
            self._kill_switch = ks_record

        self.heuristics.mark_killed(reason=reason, elapsed_ms=elapsed_now)
        self.event_bus.emit(
            EventCategory.SELF_PROTECT,
            Severity.CRITICAL,
            "KILL_SWITCH_TRIGGERED",
            f"KILL-SWITCH ENGAGED ({action_taken}): {reason}",
            pid=offending_pid,
            target="VoidBox Self-Protect",
            details={
                "reason": reason,
                "offending_pid": offending_pid,
                "action_taken": action_taken,
                "remediated_policies": remediated,
            },
            elapsed_ms=elapsed_now,
        )

        # Step 5: Immediately persist AI report to host-shared / Downloads folders
        self.save_report_now()

        if action_pref != TamperAction.FREEZE_ONLY:
            self._schedule_auto_finalize(
                delay=0.2,
                reason=f"Kill-Switch triggered: {reason}",
                terminate_target=False,
            )

    def _stop_monitors(self) -> None:
        monitors = [
            m
            for m in (
                self._self_protect,
                self._evasion_mon,
                self._clipboard_mon,
                self._fake_net_mon,
                self._tls_mon,
                self._network_mon,
                self._persistence_mon,
                self._registry_mon,
                self._file_mon,
                self._process_mon,
            )
            if m is not None
        ]
        # Signal all monitors to stop first so they wind down concurrently
        for mon in monitors:
            try:
                mon._stop_event.set()
                mon._on_stop_signal()
            except Exception:
                pass
        for mon in monitors:
            try:
                mon.stop(timeout=2.0)
            except Exception:
                pass

    def _build_summary_locked(self, running_now: bool) -> SessionSummary:
        duration_ms = round(self.event_bus.elapsed_ms(), 2) if running_now else self._duration_ms
        processes = self._process_mon.get_processes() if self._process_mon else (self._last_summary.processes if self._last_summary else [])
        connections = self._network_mon.get_connections() if self._network_mon else (self._last_summary.connections if self._last_summary else [])
        dns_queries = self._network_mon.get_dns_queries() if self._network_mon else (self._last_summary.dns_queries if self._last_summary else [])
        blocked_ips = [entry.get("ip", "") for entry in self.firewall.get_blacklist() if entry.get("ip")]

        return SessionSummary(
            session_id=self._session_id,
            started_iso=self._started_iso,
            ended_iso=self._ended_iso or utc_now_iso(),
            duration_ms=duration_ms,
            is_sandbox=self._is_sandbox,
            is_admin=self._is_admin,
            config=self._config,
            metadata=self._metadata,
            final_verdict=self.heuristics.get_status(),
            final_score=self.heuristics.get_score(),
            verdict_reason=self.heuristics.get_reason(),
            transitions=self.heuristics.get_transitions(),
            heuristic_hits=self.heuristics.get_hits(),
            processes=processes,
            connections=connections,
            dns_queries=dns_queries,
            memory_dumps=list(self._memory_dumps),
            system_diff=self._system_diff,
            kill_switch=self._kill_switch,
            blocked_ips=blocked_ips,
            yara_matches=list(self._yara_matches),
            tls_sni_records=(
                self._tls_mon.get_captured_sni()
                if self._tls_mon is not None
                else (list(self._last_summary.tls_sni_records) if self._last_summary else [])
            ),
            pcap_path=(
                self._tls_mon.pcap_path_str
                if self._tls_mon is not None
                else (self._last_summary.pcap_path if self._last_summary else "")
            ),
            quarantined_files=(
                self._quarantine.get_records()
                if self._quarantine is not None
                else (list(self._last_summary.quarantined_files) if self._last_summary else [])
            ),
            fake_net_requests=(
                self._fake_net_mon.get_intercepted_requests()
                if self._fake_net_mon is not None
                else (list(self._last_summary.fake_net_requests) if self._last_summary else [])
            ),
            events=self.event_bus.get_all_events(),
            export_paths=list(self._export_paths),
        )

    def save_report_now(self) -> list[str]:
        """Export current session AI Markdown and JSON reports safely without triggering FileMonitor tamper."""
        with self._lock:
            if not self._session_id:
                return []
            summary = self._build_summary_locked(running_now=self._running)
            roots = list(self._export_roots) if self._export_roots else resolve_export_roots()

        file_mon = self._file_mon
        if file_mon is not None and file_mon.is_running:
            file_mon.set_internal_write_suppressed(True)
        try:
            written = export_session_reports(summary, roots)
        finally:
            if file_mon is not None:
                file_mon.set_internal_write_suppressed(False)

        with self._lock:
            self._export_paths = list(written)
            if self._last_summary is not None:
                self._last_summary.export_paths = list(written)
        return written

    def build_ai_prompt_summary(self) -> str:
        """Build a bounded, clipboard-safe AI triage prompt with defanged IOCs for the current/last session."""
        with self._lock:
            if not self._session_id:
                return ""
            summary = self._build_summary_locked(running_now=self._running)
        return build_compact_ai_prompt(summary)

    def stop_session(self, terminate_target: bool = True, reason: str = "User stopped session") -> SessionSummary:
        """Finalize active session: optional dump/kill, capture diff, stop monitors, cleanup firewall, export."""
        with self._lock:
            if not self._running:
                if self._last_summary is not None:
                    return self._last_summary
                if not self._stopped_event.is_set():
                    wait_for_other = True
                else:
                    return SessionSummary(session_id="", started_iso="")
            elif self._stopping:
                wait_for_other = True
            else:
                wait_for_other = False
                self._stopping = True
                self._stop_signal.set()
                cfg = self._config

        if wait_for_other:
            self._stopped_event.wait(timeout=8.0)
            with self._lock:
                if self._last_summary is not None:
                    return self._last_summary
                return self._build_summary_locked(running_now=False)

        if cfg and cfg.auto_dump_on_stop and self._process_mon and self._process_mon.get_active_pids():
            try:
                self.dump_memory_now()
            except Exception:
                pass

        if terminate_target:
            self._terminate_all_targets()
            if self._process_mon is not None:
                self._process_mon.mark_all_killed()

        extra_dirs: list[str] = []
        if cfg and cfg.mode == TargetMode.FILE and cfg.file_path.strip():
            try:
                extra_dirs.append(str(Path(cfg.file_path.strip()).resolve().parent))
            except Exception:
                pass
        if cfg and cfg.working_dir.strip():
            extra_dirs.append(cfg.working_dir.strip())

        if self._before_snapshot is not None:
            after_snap = capture_system_snapshot(extra_dirs=extra_dirs)
            tracked = self._process_mon.get_tracked_pids() if self._process_mon else set()
            diff = compute_system_diff(self._before_snapshot, after_snap, tracked)
            with self._lock:
                self._system_diff = diff

        final_procs = self._process_mon.get_processes() if self._process_mon else []
        final_conns = self._network_mon.get_connections() if self._network_mon else []
        final_dns = self._network_mon.get_dns_queries() if self._network_mon else []

        self._stop_monitors()
        self._join_drop_threads(timeout_s=1.2)
        self.event_bus.unsubscribe(self._on_protection_event)
        self.event_bus.unsubscribe(self.heuristics.evaluate_event)

        try:
            self.firewall.cleanup_session_rules()
        except Exception:
            pass

        if self._job_mgr is not None:
            try:
                self._job_mgr.close()
            except Exception:
                pass
            self._job_mgr = None

        self.event_bus.emit(
            EventCategory.SYSTEM,
            Severity.INFO,
            "SESSION_ENDED",
            f"Session finalized ({reason})",
            target=self._session_id,
        )

        with self._lock:
            self._duration_ms = round(self.event_bus.elapsed_ms(), 2)
            self._ended_iso = utc_now_iso()
            self._running = False
            self._frozen = False
            self._timeout_deadline_perf = None
            self._timeout_total_seconds = 0
            summary = self._build_summary_locked(running_now=False)
            summary.processes = final_procs
            summary.connections = final_conns
            summary.dns_queries = final_dns
            roots = list(self._export_roots)

        self.event_bus.close_log_files()
        if self._quarantine is not None:
            try:
                self._quarantine.finalize_archives()
            except Exception:
                pass
        written = export_session_reports(summary, roots)
        summary.export_paths = written
        with self._lock:
            self._export_paths = list(written)
            self._last_summary = summary
            self._stopping = False
            self._stopped_event.set()
        return summary

    def get_behavior_graph_data(self) -> Optional[dict[str, Any]]:
        """Build behavior graph payload from the active or most recently completed session."""
        from voidbox.core.behavior_graph import build_behavior_graph

        with self._lock:
            if not self._session_id and self._last_summary is None:
                return None
            summary = self._build_summary_locked(running_now=self._running) if self._running else (
                self._last_summary or self._build_summary_locked(running_now=False)
            )
        return build_behavior_graph(summary)

    def ensure_behavior_graph_html(self) -> Optional[str]:
        """Return path to behavior_graph.html, exporting current session reports if needed."""
        with self._lock:
            for p in self._export_paths:
                if p.endswith("behavior_graph.html") and Path(p).is_file():
                    return p
        written = self.save_report_now()
        for p in written:
            if p.endswith("behavior_graph.html") and Path(p).is_file():
                return p
        return None

    def get_session_snapshot(self) -> dict[str, Any]:
        """Return live state snapshot consumed every 100ms by VoidBoxMainWindow."""
        with self._lock:
            elapsed = self.event_bus.elapsed_ms() if self._running else self._duration_ms
            remaining_s: Optional[float] = None
            if self._running and self._timeout_deadline_perf is not None:
                remaining_s = max(0.0, self._timeout_deadline_perf - time.perf_counter())

            processes = (
                self._process_mon.get_processes()
                if self._running and self._process_mon is not None
                else (list(self._last_summary.processes) if self._last_summary else [])
            )
            connections = (
                self._network_mon.get_connections()
                if self._running and self._network_mon is not None
                else (list(self._last_summary.connections) if self._last_summary else [])
            )
            dns_queries = (
                self._network_mon.get_dns_queries()
                if self._running and self._network_mon is not None
                else (list(self._last_summary.dns_queries) if self._last_summary else [])
            )

            quarantined_files = (
                self._quarantine.get_records()
                if self._quarantine is not None
                else (list(self._last_summary.quarantined_files) if self._last_summary else [])
            )
            fake_net_reqs = (
                self._fake_net_mon.get_intercepted_requests()
                if self._fake_net_mon is not None
                else (list(self._last_summary.fake_net_requests) if self._last_summary else [])
            )
            tls_sni = (
                self._tls_mon.get_captured_sni()
                if self._tls_mon is not None
                else (list(self._last_summary.tls_sni_records) if self._last_summary else [])
            )
            pcap_path = (
                self._tls_mon.pcap_path_str
                if self._tls_mon is not None
                else (self._last_summary.pcap_path if self._last_summary else "")
            )
            quarantine_dir = (
                str(self._session_dirs[0] / "quarantine")
                if self._session_dirs
                else ""
            )

            return {
                "running": self._running,
                "frozen": self._frozen,
                "session_id": self._session_id,
                "elapsed_ms": round(elapsed, 2),
                "remaining_s": remaining_s,
                "verdict": self.heuristics.get_status(),
                "score": self.heuristics.get_score(),
                "verdict_reason": self.heuristics.get_reason(),
                "transitions": self.heuristics.get_transitions(),
                "hits": self.heuristics.get_hits(),
                "processes": processes,
                "connections": connections,
                "dns_queries": dns_queries,
                "memory_dumps": list(self._memory_dumps),
                "yara_matches": list(self._yara_matches),
                "tls_sni_records": tls_sni,
                "pcap_path": pcap_path,
                "quarantined_files": quarantined_files,
                "quarantine_dir": quarantine_dir,
                "fake_net_active": bool(self._fake_net_mon is not None and self._running),
                "fake_net_url": self._fake_net_mon.proxy_url if self._fake_net_mon is not None else "",
                "fake_net_requests": fake_net_reqs,
                "fake_net_fooled_count": len(fake_net_reqs),
                "system_diff": self._system_diff,
                "kill_switch": self._kill_switch,
                "metadata": self._metadata,
                "export_paths": list(self._export_paths),
                "is_admin": self._is_admin,
                "is_sandbox": self._is_sandbox,
            }


VoidBoxController = AnalysisController
