"""Token-efficient AI Markdown and JSON report exporter for VoidBox."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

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


_LOOPBACK_IPS = frozenset({"", "0.0.0.0", "127.0.0.1", "::", "::1", "255.255.255.255"})


def defang_ip(ip: str) -> str:
    """Defang an IPv4/IPv6 address so it cannot be accidentally clicked or auto-linked."""
    cleaned = (ip or "").strip()
    if not cleaned:
        return ""
    if "." in cleaned:
        return cleaned.replace(".", "[.]")
    return cleaned.replace(":", "[:]")


def defang_domain(domain: str) -> str:
    """Defang a domain name (example.com -> example[.]com)."""
    cleaned = (domain or "").strip().rstrip(".")
    if not cleaned:
        return ""
    return cleaned.replace(".", "[.]")


def defang_url(url: str) -> str:
    """Defang an HTTP/HTTPS URL (https://evil.tld/a -> hxxps://evil[.]tld/a)."""
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    try:
        parts = urlsplit(cleaned)
        scheme = re.sub(r"^http", "hxxp", parts.scheme, flags=re.IGNORECASE)
        if parts.netloc:
            host_defanged = parts.netloc.replace(".", "[.]")
            rebuilt = f"{scheme}://{host_defanged}{parts.path}"
            if parts.query:
                rebuilt += f"?{parts.query}"
            if parts.fragment:
                rebuilt += f"#{parts.fragment}"
            return rebuilt
    except Exception:
        pass
    out = re.sub(r"^https://", "hxxps://", cleaned, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    return out.replace(".", "[.]")


def extract_defanged_iocs(summary: SessionSummary) -> dict[str, list[str]]:
    """Collect deduplicated, defanged network and memory IOCs safe for sharing."""
    urls: list[str] = []
    webhooks: list[str] = []
    domains: list[str] = []
    ips: list[str] = []
    seen_u: set[str] = set()
    seen_w: set[str] = set()
    seen_d: set[str] = set()
    seen_i: set[str] = set()

    def _add_url(raw: str, bucket: list[str], seen: set[str]) -> None:
        val = defang_url(raw)
        if val and val not in seen:
            seen.add(val)
            bucket.append(val)

    def _add_domain(raw: str) -> None:
        val = defang_domain(raw)
        if val and val not in seen_d:
            seen_d.add(val)
            domains.append(val)

    def _add_ip(raw: str) -> None:
        clean = (raw or "").strip()
        if not clean or clean in _LOOPBACK_IPS or clean.startswith("127."):
            return
        val = defang_ip(clean)
        if val and val not in seen_i:
            seen_i.add(val)
            ips.append(val)

    if summary.metadata and summary.metadata.winr_deobfuscated:
        deobf = summary.metadata.winr_deobfuscated
        for u in deobf.get("urls", []):
            _add_url(str(u), urls, seen_u)
        for ip in deobf.get("ips", []):
            _add_ip(str(ip))

    for ip in summary.blocked_ips:
        _add_ip(ip)
    for conn in summary.connections:
        if conn.remote_ip:
            _add_ip(conn.remote_ip)
        if conn.domain:
            _add_domain(conn.domain)
    for dq in summary.dns_queries:
        if dq.domain:
            _add_domain(dq.domain)
        for ip in dq.resolved_ips:
            _add_ip(ip)
    for rec in summary.tls_sni_records:
        sni_val = str(rec.get("sni") or rec.get("host") or "").strip()
        if sni_val:
            _add_domain(sni_val)
        rip = str(rec.get("remote_ip") or "").strip()
        if rip:
            _add_ip(rip)
    for md in summary.memory_dumps:
        for wh in md.webhooks:
            _add_url(wh, webhooks, seen_w)
        for u in md.urls[:25]:
            _add_url(u, urls, seen_u)
        for ip in md.ips[:25]:
            _add_ip(ip)

    return {
        "webhooks": webhooks[:20],
        "urls": urls[:30],
        "domains": domains[:30],
        "ips": ips[:30],
    }


def _collect_mitre_ids(summary: SessionSummary) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for hit in summary.heuristic_hits:
        mid = (hit.mitre_id or "").strip()
        if mid and mid not in seen:
            seen.add(mid)
            label = f"{mid} ({hit.mitre_tactic})" if hit.mitre_tactic else mid
            out.append(label)
    for ym in summary.yara_matches:
        mid = str(ym.get("mitre_id") or "").strip()
        tactic = str(ym.get("mitre_tactic") or "").strip()
        if mid and mid not in seen:
            seen.add(mid)
            label = f"{mid} ({tactic})" if tactic else mid
            out.append(label)
    return out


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
    mitre_list = _collect_mitre_ids(summary)
    if mitre_list:
        lines.append(f"- **MITRE ATT&CK Techniques:** {', '.join(f'`{m}`' for m in mitre_list)}")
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
            if pe.get("packers"):
                lines.append(f"- **PE Packer/Compiler Markers:** {', '.join(f'`{p}`' for p in pe['packers'])}")
            if pe.get("rwx_sections"):
                lines.append(f"- **PE RWX Sections:** {', '.join(f'`{r}`' for r in pe['rwx_sections'])}")
            if pe.get("suspicious_imports"):
                imp_parts = [
                    f"{cat}: {', '.join(apis[:8])}"
                    for cat, apis in pe["suspicious_imports"].items()
                    if apis
                ]
                if imp_parts:
                    lines.append(f"- **PE Categorized Imports:** {'; '.join(imp_parts)}")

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
            mitre_part = f" | MITRE=`{hit.mitre_id}`" if hit.mitre_id else ""
            lines.append(
                f"- `{tier_tag}` **{hit.rule_id}** ({hit.title}){mitre_part} | `+{hit.score_delta}` pts | "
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

    # 8. DNS Queries & TLS SNI / PCAP-Lite
    lines.append("## 8. DNS Queries & TLS SNI / PCAP-Lite")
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
    if summary.tls_sni_records:
        lines.append("")
        lines.append("### Captured TLS SNI / HTTP Host (C2 Inspection)")
        for rec in summary.tls_sni_records[:40]:
            proto = rec.get("protocol", "TLS")
            host = defang_domain(str(rec.get("sni") or rec.get("host") or ""))
            rip = defang_ip(str(rec.get("remote_ip") or ""))
            rport = rec.get("remote_port", "")
            path_part = f" path=`{_one_line(rec.get('path'), 80)}`" if rec.get("path") else ""
            lines.append(f"- `{proto}` `{host}` -> `{rip}:{rport}`{path_part}")
    if summary.pcap_path:
        lines.append(f"- **PCAP-Lite Artifact:** `{summary.pcap_path}` (openable in Wireshark)")
    if summary.fake_net_requests:
        lines.append("")
        lines.append(f"### Simulated Fake Internet (Fooled {len(summary.fake_net_requests)} C2 Request(s))")
        for req in summary.fake_net_requests[:30]:
            m = req.get("method", "GET")
            h = defang_domain(str(req.get("host") or ""))
            p = _one_line(req.get("path"), 120)
            ua = _one_line(req.get("user_agent"), 80)
            lines.append(f"- `{m}` `{h}{p}` (UA: `{ua or 'none'}`) -> served decoy `200 OK`")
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

    # 13. YARA Rule Matches
    lines.append("## 13. YARA Rule Matches")
    if summary.yara_matches:
        for ym in summary.yara_matches[:40]:
            mitre_p = f" | MITRE=`{ym.get('mitre_id')}`" if ym.get("mitre_id") else ""
            m_strs = ", ".join(ym.get("matched_strings", [])[:6])
            lines.append(
                f"- **[{ym.get('severity', 'HIGH')}]** `{ym.get('rule_name')}` ({ym.get('source_type', 'file')}){mitre_p} "
                f"| target: `{_one_line(ym.get('target'), 160)}` | strings: `{m_strs}`"
            )
    else:
        lines.append("- No YARA signatures matched.")
    lines.append("")

    # 14. Quarantined Dropped Files
    lines.append("## 14. Quarantined Dropped Files")
    if summary.quarantined_files:
        lines.append("- *Archive:* `quarantine/quarantine_infected.zip` (password: `infected`; full metadata in `quarantine/manifest.json`)")
        for qf in summary.quarantined_files[:32]:
            lines.append(
                f"- `{qf.get('quarantine_name', '')}` ({qf.get('size_bytes', 0)} bytes) | "
                f"orig: `{_one_line(qf.get('original_path'), 140)}` | `+{float(qf.get('elapsed_ms', 0.0) or 0.0):.1f} ms`"
            )
    else:
        lines.append("- No dropped files quarantined.")
    lines.append("")

    # 12. Defanged IOCs (Safe to Share)
    lines.append("## 12. Defanged IOCs (Safe to Share)")
    defanged = extract_defanged_iocs(summary)
    if any(defanged.values()):
        _append_capped_list(lines, "Webhooks (Defanged)", defanged["webhooks"], limit=20)
        _append_capped_list(lines, "URLs (Defanged)", defanged["urls"], limit=30)
        _append_capped_list(lines, "Domains (Defanged)", defanged["domains"], limit=30)
        _append_capped_list(lines, "IPs (Defanged)", defanged["ips"], limit=30)
    else:
        lines.append("- No external network or memory IOCs extracted.")
    lines.append("")

    return "\n".join(lines)


def build_compact_ai_prompt(summary: SessionSummary, max_chars: int = 6000) -> str:
    """Build a strictly size-capped, clipboard-safe AI triage prompt with defanged IOCs."""
    lines: list[str] = [
        "[VOIDBOX AI TRIAGE PROMPT]",
        "You are a malware analyst. Review this VoidBox Windows Sandbox telemetry summary and explain:",
        "1. Whether the sample is benign, suspicious, or malicious and why.",
        "2. Its execution chain, persistence, and MITRE ATT&CK techniques.",
        "3. Key network/memory IOCs and recommended containment steps.",
        "",
        f"Session: {summary.session_id or 'active'} | Verdict: [{summary.final_verdict.value}] (Score: {summary.final_score})",
        f"Reason: {_one_line(summary.verdict_reason, 220)}",
    ]

    mitre_list = _collect_mitre_ids(summary)
    if mitre_list:
        lines.append("MITRE ATT&CK: " + ", ".join(mitre_list))

    if summary.kill_switch.triggered:
        lines.append(
            f"KILL-SWITCH: Triggered at +{summary.kill_switch.elapsed_ms:.1f} ms "
            f"({summary.kill_switch.action_taken}): {_one_line(summary.kill_switch.reason, 200)}"
        )

    meta = summary.metadata
    if meta is not None:
        lines.append(f"Target: {meta.display_name} ({meta.mode.value}) | Cmd: {_one_line(meta.command_line, 200)}")
        if meta.winr_deobfuscated and meta.winr_deobfuscated.get("decoded_b64"):
            lines.append(f"Win+R Decoded: {_one_line(meta.winr_deobfuscated['decoded_b64'][0], 240)}")

    if summary.heuristic_hits:
        lines.append("\nTriggered Rules:")
        for hit in summary.heuristic_hits[:12]:
            mid = f" [{hit.mitre_id}]" if hit.mitre_id else ""
            lines.append(
                f"- [{hit.verdict_tier.value}]{mid} {hit.rule_id} (+{hit.score_delta}): {_one_line(hit.evidence, 140)}"
            )

    if summary.processes:
        lines.append("\nProcess Tree:")
        for proc in summary.processes[:12]:
            lines.append(
                f"- PID {proc.pid} (PPID {proc.ppid}) {proc.name or 'unknown'} [{proc.status}]: "
                f"{_one_line(proc.cmdline or proc.exe_path, 140)}"
            )

    defanged = extract_defanged_iocs(summary)
    if any(defanged.values()):
        lines.append("\nDefanged IOCs:")
        for label, key in (("Webhooks", "webhooks"), ("URLs", "urls"), ("Domains", "domains"), ("IPs", "ips")):
            items = defanged[key]
            if items:
                lines.append(f"- {label}: {', '.join(items[:10])}")

    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[: max_chars - 64].rstrip() + "\n... [truncated to stay clipboard-safe; see Analysis_Report.md]"
    return text


def export_session_reports(summary: SessionSummary, roots: list[Path]) -> list[str]:
    """Write Analysis_Report.md, report.json, and behavior_graph.html under <root>/<session_id>/."""
    from voidbox.core.behavior_graph import build_behavior_graph_html

    md_content = build_ai_markdown_report(summary)
    json_content = json.dumps(summary.to_dict(), indent=2, ensure_ascii=False)
    html_content = build_behavior_graph_html(summary)

    written: list[str] = []
    for root in roots:
        try:
            session_dir = Path(root) / summary.session_id
            session_dir.mkdir(parents=True, exist_ok=True)
            md_path = session_dir / "Analysis_Report.md"
            json_path = session_dir / "report.json"
            html_path = session_dir / "behavior_graph.html"

            md_path.write_text(md_content, encoding="utf-8")
            json_path.write_text(json_content, encoding="utf-8")
            html_path.write_text(html_content, encoding="utf-8")

            written.append(str(md_path))
            written.append(str(json_path))
            written.append(str(html_path))
        except Exception:
            continue
    return written
