"""Shared data models, enums, and serializable contracts for VoidBox."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Optional


class VerdictStatus(str, Enum):
    IDLE = "IDLE"
    GOOD = "GOOD"
    SUSPICIOUS = "SUSPICIOUS"
    DANGEROUS = "DANGEROUS"
    KILLED = "KILLED"


class Severity(str, Enum):
    INFO = "INFO"
    GOOD = "GOOD"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EventCategory(str, Enum):
    SYSTEM = "SYSTEM"
    PROCESS = "PROCESS"
    NETWORK = "NETWORK"
    DNS = "DNS"
    FILE = "FILE"
    REGISTRY = "REGISTRY"
    MEMORY = "MEMORY"
    EVASION = "EVASION"
    ETW = "ETW"
    HEURISTIC = "HEURISTIC"
    SELF_PROTECT = "SELF_PROTECT"
    VERDICT = "VERDICT"
    DIFF = "DIFF"


class TargetMode(str, Enum):
    FILE = "FILE"
    WIN_R = "WIN_R"


class TamperAction(str, Enum):
    FREEZE_DUMP_KILL = "FREEZE_DUMP_KILL"
    FREEZE_ONLY = "FREEZE_ONLY"
    FORCE_KILL = "FORCE_KILL"


def _serialize_value(val: Any) -> Any:
    if isinstance(val, Enum):
        return val.value
    if isinstance(val, set):
        return sorted(val)
    if hasattr(val, "to_dict"):
        return val.to_dict()
    if isinstance(val, list):
        return [_serialize_value(x) for x in val]
    if isinstance(val, dict):
        return {str(k): _serialize_value(v) for k, v in val.items()}
    return val


class _SerializableMixin:
    def to_dict(self) -> dict[str, Any]:
        raw = asdict(self)  # type: ignore[arg-type]
        return {k: _serialize_value(v) for k, v in raw.items()}


@dataclass
class TelemetryEvent(_SerializableMixin):
    event_id: int
    timestamp_iso: str
    elapsed_ms: float
    category: EventCategory
    severity: Severity
    pid: Optional[int] = None
    process_name: str = ""
    action: str = ""
    target: str = ""
    summary: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class TargetConfig(_SerializableMixin):
    mode: TargetMode = TargetMode.FILE
    file_path: str = ""
    arguments: str = ""
    working_dir: str = ""
    winr_command: str = ""
    timeout_seconds: int = 120
    block_outbound_on_start: bool = False
    strict_sandbox_net_lockdown: bool = False
    self_protect_enabled: bool = True
    tamper_action: TamperAction = TamperAction.FREEZE_DUMP_KILL
    auto_dump_on_stop: bool = True
    custom_export_dir: str = ""
    zip_bomb_guard_enabled: bool = True
    auto_kill_on_ransomware: bool = False
    auto_kill_on_malicious: bool = False
    quarantine_dropped_files: bool = True
    fake_net_enabled: bool = False
    sandbox_cloak_enabled: bool = True


@dataclass
class TargetMetadata(_SerializableMixin):
    mode: TargetMode
    display_name: str
    path: str = ""
    file_size_bytes: int = 0
    extension: str = ""
    created_iso: str = ""
    modified_iso: str = ""
    command_line: str = ""
    pe_info: dict[str, Any] = field(default_factory=dict)
    winr_deobfuscated: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


@dataclass
class ProcessInfo(_SerializableMixin):
    pid: int
    ppid: int = 0
    name: str = ""
    exe_path: str = ""
    cmdline: str = ""
    status: str = "running"
    spawned_ms: float = 0.0
    exited_ms: Optional[float] = None
    exit_code: Optional[int] = None
    cpu_percent: float = 0.0


@dataclass
class NetworkConnInfo(_SerializableMixin):
    key: str
    pid: int
    process_name: str
    protocol: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    domain: str = ""
    state: str = ""
    first_seen_ms: float = 0.0
    last_seen_ms: float = 0.0
    blocked: bool = False


@dataclass
class DnsQueryInfo(_SerializableMixin):
    domain: str
    record_type: str = ""
    resolved_ips: list[str] = field(default_factory=list)
    first_seen_ms: float = 0.0
    pid: Optional[int] = None
    process_name: str = ""


@dataclass
class HeuristicRule(_SerializableMixin):
    rule_id: str
    title: str
    verdict_tier: VerdictStatus
    score_delta: int
    description: str
    example: str
    mitre_id: str = ""
    mitre_tactic: str = ""


@dataclass
class HeuristicHit(_SerializableMixin):
    rule_id: str
    title: str
    verdict_tier: VerdictStatus
    score_delta: int
    first_seen_ms: float
    occurrences: int = 1
    evidence: str = ""
    pid: Optional[int] = None
    mitre_id: str = ""
    mitre_tactic: str = ""


@dataclass
class VerdictTransition(_SerializableMixin):
    elapsed_ms: float
    timestamp_iso: str
    from_status: VerdictStatus
    to_status: VerdictStatus
    score: int
    reason: str
    rule_id: str = ""


@dataclass
class MemoryDumpResult(_SerializableMixin):
    pid: int
    process_name: str
    elapsed_ms: float
    bytes_scanned: int = 0
    urls: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    webhooks: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    registry_paths: list[str] = field(default_factory=list)
    file_paths: list[str] = field(default_factory=list)
    suspicious_apis: list[str] = field(default_factory=list)
    evasion_strings: list[str] = field(default_factory=list)
    error: str = ""


@dataclass
class SystemSnapshot(_SerializableMixin):
    captured_iso: str
    pids: dict[int, str] = field(default_factory=dict)
    network_endpoints: set[str] = field(default_factory=set)
    files_by_dir: dict[str, dict[str, tuple[int, float]]] = field(default_factory=dict)
    registry_values: dict[str, dict[str, str]] = field(default_factory=dict)


@dataclass
class SystemDiff(_SerializableMixin):
    new_processes: list[str] = field(default_factory=list)
    terminated_processes: list[str] = field(default_factory=list)
    new_network_endpoints: list[str] = field(default_factory=list)
    created_files: list[str] = field(default_factory=list)
    modified_files: list[str] = field(default_factory=list)
    deleted_files: list[str] = field(default_factory=list)
    registry_added: list[str] = field(default_factory=list)
    registry_modified: list[str] = field(default_factory=list)
    registry_deleted: list[str] = field(default_factory=list)


@dataclass
class KillSwitchRecord(_SerializableMixin):
    triggered: bool = False
    elapsed_ms: float = 0.0
    timestamp_iso: str = ""
    reason: str = ""
    offending_pid: Optional[int] = None
    action_taken: str = ""
    remediated_policies: list[str] = field(default_factory=list)


@dataclass
class SessionSummary(_SerializableMixin):
    session_id: str
    started_iso: str
    ended_iso: str = ""
    duration_ms: float = 0.0
    is_sandbox: bool = False
    is_admin: bool = False
    config: Optional[TargetConfig] = None
    metadata: Optional[TargetMetadata] = None
    final_verdict: VerdictStatus = VerdictStatus.IDLE
    final_score: int = 0
    verdict_reason: str = ""
    transitions: list[VerdictTransition] = field(default_factory=list)
    heuristic_hits: list[HeuristicHit] = field(default_factory=list)
    processes: list[ProcessInfo] = field(default_factory=list)
    connections: list[NetworkConnInfo] = field(default_factory=list)
    dns_queries: list[DnsQueryInfo] = field(default_factory=list)
    memory_dumps: list[MemoryDumpResult] = field(default_factory=list)
    system_diff: Optional[SystemDiff] = None
    kill_switch: KillSwitchRecord = field(default_factory=KillSwitchRecord)
    blocked_ips: list[str] = field(default_factory=list)
    yara_matches: list[dict[str, Any]] = field(default_factory=list)
    tls_sni_records: list[dict[str, Any]] = field(default_factory=list)
    pcap_path: str = ""
    quarantined_files: list[dict[str, Any]] = field(default_factory=list)
    fake_net_requests: list[dict[str, Any]] = field(default_factory=list)
    events: list[TelemetryEvent] = field(default_factory=list)
    export_paths: list[str] = field(default_factory=list)
