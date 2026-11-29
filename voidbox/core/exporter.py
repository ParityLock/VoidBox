"""Token-efficient AI Markdown and JSON report exporter for VoidBox."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Iterable

from voidbox.core.models import (
    EventCategory,
    SessionSummary,
    Severity,
    TelemetryEvent,
    VerdictStatus,
)


def resolve_export_roots(custom_dir: str = "") -> list[Path]:
    """Return deduplicated report export root directories across Downloads, SandboxShare, and custom path."""
    candidates: list[Path] = [Path.home() / "Downloads" / "VoidBox_Reports"]

    wdag_share = Path(r"C:\Users\WDAGUtilityAccount\Desktop\SandboxShare")
    host_share = Path(r"C:\SandboxShare")
    if wdag_share.is_dir():
        candidates.append(wdag_share / "Reports")
    elif host_share.is_dir():
        candidates.append(host_share / "Reports")

    if custom_dir and custom_dir.strip():
        candidates.append(Path(custom_dir.strip()))

    unique: list[Path] = []
    seen: set[str] = set()
    for cand in candidates:
        try:
            resolved = cand.resolve()
        except Exception:
            resolved = cand
        norm = os.path.normcase(str(resolved))
        if norm not in seen:
            seen.add(norm)
            unique.append(resolved)
    return unique


def _verdict_tag(status: VerdictStatus) -> str:
    return f"[{status.value}]"


def _one_line(text: object, limit: int = 240) -> str:
    s = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    if len(s) > limit:
        return s[: limit - 3] + "..."
    return s


def _append_capped_list(lines: list[str], label: str, items: Iterable[str], limit: int = 40) -> None:
    item_list = list(items)
    if not item_list:
        return
    lines.append(f"- **{label}** ({len(item_list)}):")
    for item in item_list[:limit]:
        lines.append(f"  - `{_one_line(item, 220)}`")
    if len(item_list) > limit:
        lines.append(f"  - ... ({len(item_list) - limit} more omitted)")


def _select_key_events(events: list[TelemetryEvent], max_events: int = 80) -> tuple[list[TelemetryEvent], int]:
    key_cats = {
        EventCategory.FILE,
        EventCategory.REGISTRY,
        EventCategory.ETW,
        EventCategory.EVASION,
        EventCategory.SELF_PROTECT,
    }
    relevant = [
        ev
        for ev in events
        if ev.category in key_cats or ev.severity in (Severity.HIGH, Severity.CRITICAL)
    ]
    total = len(relevant)
    if total <= max_events:
        return relevant, total

    sev_rank = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
        Severity.GOOD: 5,
    }
    prioritized = sorted(relevant, key=lambda e: (sev_rank.get(e.severity, 9), e.event_id))
    selected = sorted(prioritized[:max_events], key=lambda e: e.event_id)
    return selected, total


def build_ai_markdown_report(summary: SessionSummary) -> str:
    """Build a token-efficient, ASCII-tagged AI analysis Markdown report (no file hashes, no graphic emojis)."""
    lines: list[str] = []

    lines.append("[AI SECURITY ANALYST BRIEF]")
    lines.append(
        "Analyze the VoidBox behavioral sandbox telemetry below. Assess: "
        "(1) malicious intent and attack chain stage, "
        "(2) persistence or policy-tampering mechanisms, "
        "(3) C2 / network / DNS / memory IOCs, and "
        "(4) concrete containment and remediation steps."
    )
    lines.append("")

    verdict_tag = _verdict_tag(summary.final_verdict)
    lines.append(f"# VoidBox Session Report: {summary.session_id} {verdict_tag}")
    lines.append("")

    # 1. Verdict & Overview
    lines.append("## 1. Verdict & Session Summary")
    lines.append(f"- **Final Verdict:** `{verdict_tag}` (Score: `{summary.final_score}`)")
    lines.append(f"- **Verdict Reason:** {_one_line(summary.verdict_reason, 300)}")
    lines.append(f"- **Started (UTC):** `{summary.started_iso}`")
    if summary.ended_iso:
        lines.append(f"- **Ended (UTC):** `{summary.ended_iso}`")
    lines.append(f"- **Duration:** `{summary.duration_ms:.1f} ms` ({summary.duration_ms / 1000.0:.2f} s)")
    env_label = "Windows Sandbox" if summary.is_sandbox else "Host Windows"
    priv_label = "Administrator" if summary.is_admin else "Standard User"
    lines.append(f"- **Environment:** `{env_label}` | **Privilege:** `{priv_label}`")
    if summary.config is not None:
        cfg = summary.config
        lines.append(
            f"- **Run Config:** mode=`{cfg.mode.value}`, timeout=`{cfg.timeout_seconds}s`, "
            f"block_outbound=`{cfg.block_outbound_on_start}`, strict_lockdown=`{cfg.strict_sandbox_net_lockdown}`, "
            f"self_protect=`{cfg.self_protect_enabled}`, tamper_action=`{cfg.tamper_action.value}`"
        )
    lines.append("")

    # 2. Kill-Switch
    lines.append("## 2. Kill-Switch & Self-Protection")
    ks = summary.kill_switch
    if ks.triggered:
        lines.append(f"- **Status:** `[KILLED]` Triggered at `+{ks.elapsed_ms:.1f} ms` (`{ks.timestamp_iso}`)")
        lines.append(f"- **Reason:** {_one_line(ks.reason, 300)}")
        if ks.offending_pid is not None:
            lines.append(f"- **Offending PID:** `{ks.offending_pid}`")
        if ks.action_taken:
            lines.append(f"- **Action Taken:** `{ks.action_taken}`")
        if ks.remediated_policies:
            lines.append(f"- **Remediated Policies:** {', '.join(f'`{p}`' for p in ks.remediated_policies)}")
    else:
        lines.append("- **Status:** Not triggered.")
    lines.append("")

    # 3. Verdict Escalation Timeline
    lines.append("## 3. Verdict Escalation Timeline")
    if summary.transitions:
        for tr in summary.transitions:
            rule_part = f" [{tr.rule_id}]" if tr.rule_id else ""
            lines.append(
                f"- `+{tr.elapsed_ms:.1f} ms` `{tr.from_status.value}` -> `{tr.to_status.value}` "
                f"(score `{tr.score}`){rule_part}: {_one_line(tr.reason, 220)}"
            )
    else:
        lines.append("- No verdict transitions recorded.")
    lines.append("")

    # 4. Target Metadata (NO long hashes)
    lines.append("## 4. Target Metadata")
    meta = summary.metadata
    if meta is not None:
        lines.append(f"- **Mode:** `{meta.mode.value}` | **Display Name:** `{_one_line(meta.display_name, 120)}`")
        if meta.path:
            lines.append(f"- **Path:** `{meta.path}`")
        if meta.file_size_bytes or meta.extension:
            lines.append(f"- **Size:** `{meta.file_size_bytes} bytes` | **Extension:** `{meta.extension or 'none'}`")
        if meta.created_iso or meta.modified_iso:
            lines.append(f"- **Timestamps (UTC):** created=`{meta.created_iso}`, modified=`{meta.modified_iso}`")
        if meta.command_line:
            lines.append(f"- **Command Line:** `{_one_line(meta.command_line, 320)}`")

        if meta.pe_info and meta.pe_info.get("is_pe"):
            pe = meta.pe_info
            lines.append(
                f"- **PE Info:** arch=`{pe.get('machine')}`, subsystem=`{pe.get('subsystem')}`, "
                f"compiled=`{pe.get('compile_timestamp_utc')}`, sections=`{pe.get('number_of_sections')}`, "
                f"signed=`{pe.get('has_authenticode_sig')}`, packed_warning=`{pe.get('packed_warning')}` "
                f"(max_entropy=`{pe.get('max_entropy', 0.0):.3f}`)"
            )
            if pe.get("sections"):
                sec_str = ", ".join(
                    f"{s.get('name')}={s.get('entropy')}" for s in pe["sections"][:12]
                )
                lines.append(f"- **PE Sections:** `{sec_str}`")
            if pe.get("suspicious_apis"):
                lines.append(f"- **PE Suspicious APIs:** {', '.join(f'`{a}`' for a in pe['suspicious_apis'])}")

        if meta.winr_deobfuscated:
            deobf = meta.winr_deobfuscated
            lines.append(f"- **Win+R Obfuscated:** `{deobf.get('is_obfuscated', False)}`")
            if deobf.get("normalized"):
                lines.append(f"- **Win+R Normalized:** `{_one_line(deobf['normalized'], 320)}`")
            if deobf.get("lolbins"):
                lines.append(f"- **Win+R LOLBins:** {', '.join(f'`{x}`' for x in deobf['lolbins'])}")
            if deobf.get("urls"):
                lines.append(f"- **Win+R URLs:** {', '.join(f'`{x}`' for x in deobf['urls'][:10])}")
            if deobf.get("ips"):
                lines.append(f"- **Win+R IPs:** {', '.join(f'`{x}`' for x in deobf['ips'][:10])}")
            for idx, dec in enumerate(deobf.get("decoded_b64", [])[:5], start=1):
                lines.append(f"- **Win+R Decoded Base64 #{idx}:** `{_one_line(dec, 300)}`")
            if deobf.get("flags"):
                lines.append(f"- **Win+R Flags:** {'; '.join(deobf['flags'])}")

        if meta.notes:
            lines.append(f"- **Notes:** {'; '.join(_one_line(n, 160) for n in meta.notes)}")
    else:
        lines.append("- Target metadata unavailable.")
    lines.append("")

    # 5. Triggered Heuristic Hits
    lines.append("## 5. Triggered Heuristic Hits")
    if summary.heuristic_hits:
        for hit in summary.heuristic_hits:
            tier_tag = _verdict_tag(hit.verdict_tier)
            pid_part = f" pid=`{hit.pid}`" if hit.pid is not None else ""
            lines.append(
                f"- `{tier_tag}` **{hit.rule_id}** ({hit.title}) | `+{hit.score_delta}` pts | "
                f"hits=`{hit.occurrences}` | `+{hit.first_seen_ms:.1f} ms`{pid_part} | "
                f"evidence: `{_one_line(hit.evidence, 220)}`"
            )
    else:
        lines.append("- No heuristic rules triggered.")
    lines.append("")

    # 6. Process Tree
    lines.append("## 6. Process Tree")
    if summary.processes:
        for proc in summary.processes[:60]:
            exit_str = f"exit={proc.exit_code}" if proc.exit_code is not None else "active"
            lines.append(
                f"- PID `{proc.pid}` (PPID `{proc.ppid}`) `{proc.name or 'unknown'}` [{proc.status}, {exit_str}] "
                f"`+{proc.spawned_ms:.1f} ms`: `{_one_line(proc.cmdline or proc.exe_path, 220)}`"
            )
        if len(summary.processes) > 60:
            lines.append(f"- ... ({len(summary.processes) - 60} additional processes omitted)")
    else:
        lines.append("- No processes recorded.")
    lines.append("")

    # 7. Network & Blocked IPs
    lines.append("## 7. Network Connections & Blocked IPs")
    if summary.blocked_ips:
        lines.append(f"- **[BLOCKED] IPs ({len(summary.blocked_ips)}):** {', '.join(f'`{ip}`' for ip in summary.blocked_ips)}")
    if summary.connections:
        for conn in summary.connections[:60]:
            blk = " `[BLOCKED]`" if conn.blocked else ""
            dom = f" ({conn.domain})" if conn.domain else ""
            lines.append(
                f"- `{conn.protocol}` PID `{conn.pid}` (`{conn.process_name}`) "
                f"`{conn.local_ip}:{conn.local_port}` -> `{conn.remote_ip}:{conn.remote_port}`{dom} "
                f"[{conn.state}]{blk}"
            )
        if len(summary.connections) > 60:
            lines.append(f"- ... ({len(summary.connections) - 60} additional connections omitted)")
    elif not summary.blocked_ips:
        lines.append("- No network connections or blocked IPs recorded.")
    lines.append("")

    # 8. DNS Queries
    lines.append("## 8. DNS Queries")
    if summary.dns_queries:
        for dq in summary.dns_queries[:60]:
            ips_str = ", ".join(dq.resolved_ips) if dq.resolved_ips else "unresolved"
            proc_part = f" PID `{dq.pid}` ({dq.process_name})" if dq.pid is not None else ""
            lines.append(
                f"- `+{dq.first_seen_ms:.1f} ms` `{dq.domain}` [{dq.record_type or 'A'}] -> `{ips_str}`{proc_part}"
            )
        if len(summary.dns_queries) > 60:
            lines.append(f"- ... ({len(summary.dns_queries) - 60} additional DNS queries omitted)")
    else:
        lines.append("- No DNS queries captured.")
    lines.append("")

    # 9. Key File / Registry / ETW / Evasion / Self-Protect Events
    lines.append("## 9. Key File, Registry, ETW, Evasion & Self-Protect Events")
    key_events, total_key = _select_key_events(summary.events, max_events=80)
    if key_events:
        for ev in key_events:
            proc_part = f" PID `{ev.pid}` ({ev.process_name})" if ev.pid is not None else ""
            lines.append(
                f"- `+{ev.elapsed_ms:.1f} ms` [{ev.category.value}/{ev.severity.value}] `{ev.action}`{proc_part}: "
                f"{_one_line(ev.summary or ev.target, 220)}"
            )
        if total_key > len(key_events):
            lines.append(f"- ... ({total_key - len(key_events)} additional lower-priority events omitted; see report.json)")
    else:
        lines.append("- No key filesystem, registry, ETW, evasion, or self-protection events recorded.")
    lines.append("")

    # 10. System Diff
    lines.append("## 10. System State Diff")
    diff = summary.system_diff
    if diff is not None:
        has_any = any(
            [
                diff.new_processes,
                diff.terminated_processes,
                diff.new_network_endpoints,
                diff.created_files,
                diff.modified_files,
                diff.deleted_files,
                diff.registry_added,
                diff.registry_modified,
                diff.registry_deleted,
            ]
        )
        if has_any:
            _append_capped_list(lines, "New Processes", diff.new_processes, limit=30)
            _append_capped_list(lines, "Terminated Processes", diff.terminated_processes, limit=30)
            _append_capped_list(lines, "New Network Endpoints", diff.new_network_endpoints, limit=30)
            _append_capped_list(lines, "Created Files", diff.created_files, limit=40)
            _append_capped_list(lines, "Modified Files", diff.modified_files, limit=40)
            _append_capped_list(lines, "Deleted Files", diff.deleted_files, limit=40)
            _append_capped_list(lines, "Registry Added", diff.registry_added, limit=30)
            _append_capped_list(lines, "Registry Modified", diff.registry_modified, limit=30)
            _append_capped_list(lines, "Registry Deleted", diff.registry_deleted, limit=30)
        else:
            lines.append("- No filesystem, registry, process, or endpoint changes detected.")
    else:
        lines.append("- System diff not captured.")
    lines.append("")

    # 11. Memory IOCs
    lines.append("## 11. Memory Dump IOCs")
    if summary.memory_dumps:
        for md in summary.memory_dumps:
            lines.append(
                f"### PID `{md.pid}` (`{md.process_name or 'unknown'}`) @ `+{md.elapsed_ms:.1f} ms` "
                f"({md.bytes_scanned} bytes scanned)"
            )
            if md.error:
                lines.append(f"- **Scan Note:** `{_one_line(md.error, 200)}`")
            _append_capped_list(lines, "Webhooks", md.webhooks, limit=20)
            _append_capped_list(lines, "URLs", md.urls, limit=25)
            _append_capped_list(lines, "IPs", md.ips, limit=25)
            _append_capped_list(lines, "Commands", md.commands, limit=20)
            _append_capped_list(lines, "Registry Paths", md.registry_paths, limit=20)
            _append_capped_list(lines, "File Paths", md.file_paths, limit=20)
            _append_capped_list(lines, "Suspicious APIs", md.suspicious_apis, limit=25)
            _append_capped_list(lines, "Evasion Strings", md.evasion_strings, limit=20)
    else:
        lines.append("- No memory dumps recorded.")
    lines.append("")

    return "\n".join(lines)


def export_session_reports(summary: SessionSummary, roots: list[Path]) -> list[str]:
    """Write AI_Analysis_Report.md and report.json under <root>/<session_id>/ for each root."""
    md_content = build_ai_markdown_report(summary)
    json_content = json.dumps(summary.to_dict(), indent=2, ensure_ascii=False)

    written: list[str] = []
    for root in roots:
        try:
            session_dir = Path(root) / summary.session_id
            session_dir.mkdir(parents=True, exist_ok=True)
            md_path = session_dir / "AI_Analysis_Report.md"
            json_path = session_dir / "report.json"

            md_path.write_text(md_content, encoding="utf-8")
            json_path.write_text(json_content, encoding="utf-8")

            written.append(str(md_path))
            written.append(str(json_path))
        except Exception:
            continue
    return written
