"""Shared behavioral attack graph model and self-contained offline HTML renderer.

Builds a clean, deduplicated directed graph from a SessionSummary:
    Target -> Process Tree -> Files / Registry / Network & TLS SNI / DNS / Clipboard -> YARA / Kill-Switch

Used both by:
  1. `behavior_graph.html` (zero-dependency offline interactive SVG report for browser viewing)
  2. `voidbox/gui/graph_view.py` (native PyQt5 QGraphicsView Behavior Map tab)
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

from voidbox.core.allowlist import load_baseline_allowlist
from voidbox.core.models import EventCategory, SessionSummary, VerdictStatus

_SEVERITY_RANK = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "GOOD": 1,
    "INFO": 0,
}


def _stable_id(prefix: str, key: str) -> str:
    """Deterministic content-based node ID so live Behavior Map updates never collide or steal edges."""
    digest = hashlib.sha1((key or "").encode("utf-8", errors="ignore")).hexdigest()[:12]
    return f"{prefix}:{digest}"


def _defang_ip(ip: str) -> str:
    s = (ip or "").strip()
    if not s:
        return ""
    return s.replace(".", "[.]") if "." in s else s.replace(":", "[:]")


def _defang_domain(domain: str) -> str:
    s = (domain or "").strip().rstrip(".")
    return s.replace(".", "[.]") if s else ""


def _short(text: str, limit: int = 44) -> str:
    s = (text or "").replace("\r", " ").replace("\n", " ").strip()
    if len(s) <= limit:
        return s
    return s[: limit - 3] + "..."


def _severity_from_verdict(verdict: VerdictStatus) -> str:
    if verdict in (VerdictStatus.KILLED, VerdictStatus.DANGEROUS):
        return "CRITICAL"
    if verdict == VerdictStatus.SUSPICIOUS:
        return "MEDIUM"
    if verdict == VerdictStatus.GOOD:
        return "GOOD"
    return "INFO"


def build_behavior_graph(summary: SessionSummary) -> dict[str, Any]:
    """Construct a layered directed behavior graph dictionary from a SessionSummary."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    node_ids: set[str] = set()
    edge_keys: set[tuple[str, str, str]] = set()

    def add_node(
        node_id: str,
        kind: str,
        label: str,
        subtitle: str = "",
        severity: str = "INFO",
        mitre: str = "",
        layer: int = 1,
        details: dict[str, Any] | None = None,
    ) -> str:
        if node_id in node_ids:
            return node_id
        node_ids.add(node_id)
        nodes.append(
            {
                "id": node_id,
                "kind": kind,
                "label": _short(label, 42) or node_id,
                "full_label": label or node_id,
                "subtitle": _short(subtitle, 46),
                "severity": severity.upper(),
                "mitre": mitre,
                "layer": layer,
                "details": details or {},
            }
        )
        return node_id

    def add_edge(source: str, target: str, label: str, severity: str = "INFO") -> None:
        if source not in node_ids or target not in node_ids or source == target:
            return
        key = (source, target, label)
        if key in edge_keys:
            return
        edge_keys.add(key)
        edges.append(
            {
                "source": source,
                "target": target,
                "label": label,
                "severity": severity.upper(),
            }
        )

    # Index heuristic severity & MITRE by PID
    pid_sev: dict[int, str] = {}
    pid_mitre: dict[int, str] = {}
    mitre_all: list[str] = []
    mitre_seen: set[str] = set()
    for hit in summary.heuristic_hits:
        mid = (hit.mitre_id or "").strip()
        if mid and mid not in mitre_seen:
            mitre_seen.add(mid)
            mitre_all.append(mid)
        if hit.pid is not None:
            sev = "CRITICAL" if hit.verdict_tier in (VerdictStatus.DANGEROUS, VerdictStatus.KILLED) else (
                "MEDIUM" if hit.verdict_tier == VerdictStatus.SUSPICIOUS else "GOOD"
            )
            cur = pid_sev.get(hit.pid, "INFO")
            if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(cur, 0):
                pid_sev[hit.pid] = sev
            if mid and hit.pid not in pid_mitre:
                pid_mitre[hit.pid] = mid

    for ym in summary.yara_matches:
        mid = str(ym.get("mitre_id") or "").strip()
        if mid and mid not in mitre_seen:
            mitre_seen.add(mid)
            mitre_all.append(mid)

    # 1. Root Target Node (Layer 0)
    target_name = summary.metadata.display_name if summary.metadata else (summary.session_id or "Target")
    target_sub = f"{summary.final_verdict.value} | Score {summary.final_score}"
    root_details: dict[str, Any] = {
        "session_id": summary.session_id,
        "verdict": summary.final_verdict.value,
        "score": summary.final_score,
        "reason": summary.verdict_reason,
        "duration_ms": round(summary.duration_ms, 1),
        "environment": "Windows Sandbox" if summary.is_sandbox else "Host OS",
    }
    if summary.metadata:
        root_details["mode"] = summary.metadata.mode.value
        root_details["path"] = summary.metadata.path
        root_details["command_line"] = summary.metadata.command_line
        if summary.metadata.winr_deobfuscated:
            root_details["winr_deobfuscated"] = summary.metadata.winr_deobfuscated
    add_node(
        "root",
        kind="target",
        label=target_name,
        subtitle=target_sub,
        severity=_severity_from_verdict(summary.final_verdict),
        layer=0,
        details=root_details,
    )

    # 2. Process Tree Nodes (Layer 1..2 based on depth)
    procs_by_pid = {p.pid: p for p in summary.processes[:40]}
    proc_depth: dict[int, int] = {}

    def _depth(pid: int, seen: set[int] | None = None) -> int:
        if pid in proc_depth:
            return proc_depth[pid]
        seen = seen or set()
        if pid in seen:
            return 1
        seen.add(pid)
        p = procs_by_pid.get(pid)
        if p is None or p.ppid not in procs_by_pid or p.ppid == pid:
            proc_depth[pid] = 1
            return 1
        d = min(2, _depth(p.ppid, seen) + 1)
        proc_depth[pid] = d
        return d

    for proc in summary.processes[:40]:
        d = _depth(proc.pid)
        nid = f"proc:{proc.pid}"
        sev = pid_sev.get(proc.pid, "INFO")
        if proc.status == "killed" and _SEVERITY_RANK.get(sev, 0) < 4:
            sev = "HIGH"
        raw_name = (proc.name or "").strip()
        is_ephemeral_unqueried = (
            (not proc.exe_path and not proc.cmdline)
            and (not raw_name or raw_name.lower() == f"pid_{proc.pid}")
        )
        if is_ephemeral_unqueried:
            display_label = f"PID {proc.pid} (ephemeral)"
            display_sub = f"short-lived / exited before query | +{proc.spawned_ms:.0f} ms"
        else:
            display_label = raw_name or f"PID {proc.pid}"
            display_sub = f"PID {proc.pid} | +{proc.spawned_ms:.0f} ms | {proc.status}"

        proc_details: dict[str, Any] = {
            "pid": proc.pid,
            "ppid": proc.ppid,
            "name": raw_name or f"pid_{proc.pid}",
            "exe_path": proc.exe_path,
            "cmdline": proc.cmdline,
            "status": proc.status,
            "exit_code": proc.exit_code,
            "spawned_ms": round(proc.spawned_ms, 1),
        }
        if is_ephemeral_unqueried:
            proc_details["note"] = (
                "Captured via Win32 Job Object IOCP; process terminated before user-mode "
                "QueryFullProcessImageName/PEB inspection could complete (normal Win32 race for <15 ms children)."
            )

        add_node(
            nid,
            kind="process",
            label=display_label,
            subtitle=display_sub,
            severity=sev,
            mitre=pid_mitre.get(proc.pid, ""),
            layer=d,
            details=proc_details,
        )

    for proc in summary.processes[:40]:
        nid = f"proc:{proc.pid}"
        parent_id = f"proc:{proc.ppid}" if (proc.ppid in procs_by_pid and proc.ppid != proc.pid) else "root"
        add_edge(parent_id, nid, "spawns", severity=pid_sev.get(proc.pid, "INFO"))

    max_proc_layer = max(proc_depth.values(), default=1)
    artifact_layer = max_proc_layer + 1
    detection_layer = artifact_layer + 1

    def _owner_node(pid: int | None) -> str:
        if pid is not None and f"proc:{pid}" in node_ids:
            return f"proc:{pid}"
        if summary.processes and f"proc:{summary.processes[0].pid}" in node_ids:
            return f"proc:{summary.processes[0].pid}"
        return "root"

    # 3. Filesystem Artifacts (prioritize dropped executables & high severity, cap 24)
    allowlist = load_baseline_allowlist()
    file_events = [e for e in summary.events if e.category == EventCategory.FILE]
    file_events.sort(
        key=lambda e: (
            0 if (e.details or {}).get("dropped_exec") else 1,
            -_SEVERITY_RANK.get(e.severity.value, 0),
            e.elapsed_ms,
        )
    )
    seen_files: set[str] = set()
    file_node_by_path: dict[str, str] = {}
    file_count = 0
    for ev in file_events:
        if file_count >= 24:
            break
        fpath = str((ev.details or {}).get("path") or ev.target or "").strip()
        if not fpath or allowlist.is_ignored_file(fpath):
            continue
        norm = fpath.lower()
        if norm in seen_files:
            continue
        seen_files.add(norm)
        file_count += 1
        nid = _stable_id("file", norm)
        file_node_by_path[norm] = nid
        is_drop = bool((ev.details or {}).get("dropped_exec"))
        action_lbl = "drops" if is_drop else (ev.action.replace("FILE_", "").lower() or "writes")
        add_node(
            nid,
            kind="file",
            label=os.path.basename(fpath) or fpath,
            subtitle=f"{ev.action} | +{ev.elapsed_ms:.0f} ms",
            severity=ev.severity.value,
            mitre="T1105" if is_drop else "",
            layer=artifact_layer,
            details={
                "path": fpath,
                "action": ev.action,
                "dropped_exec": is_drop,
                "elapsed_ms": round(ev.elapsed_ms, 1),
                "summary": ev.summary,
            },
        )
        add_edge(_owner_node(ev.pid), nid, action_lbl, severity=ev.severity.value)

    if summary.system_diff and file_count < 24:
        for fpath in summary.system_diff.created_files[:12]:
            if file_count >= 24:
                break
            norm = fpath.lower()
            if norm in seen_files:
                continue
            seen_files.add(norm)
            file_count += 1
            nid = _stable_id("file", norm)
            file_node_by_path[norm] = nid
            add_node(
                nid,
                kind="file",
                label=os.path.basename(fpath) or fpath,
                subtitle="Created (System Diff)",
                severity="LOW",
                layer=artifact_layer,
                details={"path": fpath, "source": "system_diff"},
            )
            add_edge(_owner_node(None), nid, "creates", severity="LOW")

    # 4. Registry Artifacts (cap 18)
    reg_events = [e for e in summary.events if e.category == EventCategory.REGISTRY]
    seen_regs: set[str] = set()
    reg_count = 0
    for ev in reg_events:
        if reg_count >= 18:
            break
        rkey = (ev.target or ev.summary or "").strip()
        if not rkey or rkey.lower() in seen_regs:
            continue
        seen_regs.add(rkey.lower())
        reg_count += 1
        nid = _stable_id("reg", rkey.lower())
        short_key = rkey.split("\\")[-1] if "\\" in rkey else rkey
        add_node(
            nid,
            kind="registry",
            label=short_key,
            subtitle=f"{ev.action} | +{ev.elapsed_ms:.0f} ms",
            severity=ev.severity.value,
            mitre="T1547.001" if "run" in rkey.lower() else "",
            layer=artifact_layer,
            details={"key": rkey, "action": ev.action, "summary": ev.summary, "details": ev.details},
        )
        add_edge(_owner_node(ev.pid), nid, "reg write", severity=ev.severity.value)

    # 5. Network Connections + TLS SNI / HTTP Host (cap 20)
    seen_net: set[str] = set()
    net_count = 0
    for conn in summary.connections[:20]:
        if not conn.remote_ip or conn.remote_ip in ("0.0.0.0", "127.0.0.1", "::", "::1"):
            continue
        key = f"{conn.remote_ip}:{conn.remote_port}"
        if key in seen_net:
            continue
        seen_net.add(key)
        net_count += 1
        nid = _stable_id("net", key)
        def_ip = _defang_ip(conn.remote_ip)
        def_dom = _defang_domain(conn.domain) if conn.domain else ""
        lbl = f"{def_dom or def_ip}:{conn.remote_port}"
        sev = "HIGH" if conn.blocked else "MEDIUM"
        add_node(
            nid,
            kind="network",
            label=lbl,
            subtitle=f"{conn.protocol} | {conn.state}" + (" | BLOCKED" if conn.blocked else ""),
            severity=sev,
            mitre="T1071",
            layer=artifact_layer,
            details={
                "protocol": conn.protocol,
                "remote_ip": def_ip,
                "remote_port": conn.remote_port,
                "domain": def_dom,
                "state": conn.state,
                "blocked": conn.blocked,
                "pid": conn.pid,
                "process_name": conn.process_name,
            },
        )
        add_edge(_owner_node(conn.pid), nid, "blocked" if conn.blocked else "connects", severity=sev)

    conn_pid_by_ip: dict[str, int] = {
        c.remote_ip: c.pid for c in summary.connections if c.remote_ip and c.pid
    }
    for rec in summary.tls_sni_records[:16]:
        sni = str(rec.get("sni") or rec.get("host") or "").strip()
        rip = str(rec.get("remote_ip") or "").strip()
        rport = rec.get("remote_port", "")
        proto = str(rec.get("protocol") or "TLS")
        if not sni or allowlist.is_ignored_domain(sni):
            continue
        key = f"sni:{sni.lower()}:{rport}"
        if key in seen_net:
            continue
        seen_net.add(key)
        net_count += 1
        nid = _stable_id("net", key)
        def_sni = _defang_domain(sni)
        matched_pid = conn_pid_by_ip.get(rip)
        add_node(
            nid,
            kind="network",
            label=def_sni,
            subtitle=f"{proto} SNI -> {_defang_ip(rip)}:{rport}" + ("" if matched_pid else " (unattributed)"),
            severity="MEDIUM" if matched_pid else "INFO",
            mitre="T1071.001" if matched_pid else "",
            layer=artifact_layer,
            details={
                "protocol": proto,
                "sni": def_sni,
                "remote_ip": _defang_ip(rip),
                "remote_port": rport,
                "path": rec.get("path", ""),
                "attributed_pid": matched_pid,
            },
        )
        if matched_pid is not None:
            add_edge(_owner_node(matched_pid), nid, f"{proto} SNI", severity="MEDIUM")
        else:
            if "net:unattributed_hub" not in node_ids:
                add_node(
                    "net:unattributed_hub",
                    kind="network",
                    label="OS Raw Socket (Unattributed)",
                    subtitle="Host-wide SIO_RCVALL capture (no socket match)",
                    severity="INFO",
                    layer=max_proc_layer,
                    details={"note": "Captured via host-wide IPv4 raw socket without a matching target TCP connection."},
                )
            add_edge("net:unattributed_hub", nid, f"{proto} SNI", severity="INFO")

    for req in summary.fake_net_requests[:16]:
        host = str(req.get("host") or "").strip()
        path = str(req.get("path") or "").strip()
        method = str(req.get("method") or "GET").strip()
        key = f"fakenet:{method}:{host.lower()}:{path[:60]}"
        if key in seen_net:
            continue
        seen_net.add(key)
        net_count += 1
        nid = _stable_id("net", key)
        def_host = _defang_domain(host) if host else _defang_ip("127.0.0.1")
        add_node(
            nid,
            kind="network",
            label=f"FakeNet Fooled: {def_host}",
            subtitle=f"{method} {path[:42]} -> decoy 200 OK",
            severity="HIGH",
            mitre="T1071.001",
            layer=artifact_layer,
            details={
                "source": "FakeNetSimulator",
                "method": method,
                "host": def_host,
                "path": path,
                "user_agent": req.get("user_agent", ""),
                "body_preview": req.get("body_preview", ""),
            },
        )
        add_edge(_owner_node(None), nid, "fooled by FakeNet", severity="HIGH")

    # 6. DNS Queries (cap 16, filtered by allowlist; unattributed OS cache grouped honestly)
    seen_dns: set[str] = set()
    dns_count = 0
    for dq in summary.dns_queries[:16]:
        dom = (dq.domain or "").strip().lower()
        if not dom or dom in seen_dns or allowlist.is_ignored_domain(dom):
            continue
        seen_dns.add(dom)
        dns_count += 1
        nid = _stable_id("dns", dom)
        def_dom = _defang_domain(dom)
        ips = [_defang_ip(ip) for ip in dq.resolved_ips[:4]]
        is_unattributed = dq.pid is None
        add_node(
            nid,
            kind="dns",
            label=def_dom,
            subtitle=f"DNS {dq.record_type or 'A'} -> {', '.join(ips) or 'unresolved'}",
            severity="LOW",
            layer=artifact_layer,
            details={
                "domain": def_dom,
                "record_type": dq.record_type,
                "resolved_ips": ips,
                "pid": dq.pid,
                "attribution": "global Windows DNS cache (no PID)" if is_unattributed else f"PID {dq.pid}",
            },
        )
        if is_unattributed:
            if "os_dns" not in node_ids:
                add_node(
                    "os_dns",
                    kind="dns",
                    label="OS DNS Cache (Unattributed)",
                    subtitle="Global Windows cache (detached from target)",
                    severity="INFO",
                    layer=max_proc_layer,
                    details={
                        "note": "Windows DnsGetCacheDataTable reports global OS DNS entries without PID attribution. Intentionally detached from the target tree so host background activity is never misattributed to the sample."
                    },
                )
            add_edge("os_dns", nid, "OS DNS cache", severity="LOW")
        else:
            add_edge(_owner_node(dq.pid), nid, "DNS query", severity="LOW")

    # 7. Clipboard / Evasion Highlights (cap 10)
    clip_count = 0
    for ev in summary.events:
        if ev.category == EventCategory.EVASION and ev.action in ("CLIPBOARD_CRYPTO_SWAP", "CLIPBOARD_SUSPICIOUS_CMD"):
            if clip_count >= 10:
                break
            clip_count += 1
            nid = f"clip:{clip_count}"
            add_node(
                nid,
                kind="clipboard",
                label=ev.action.replace("CLIPBOARD_", "Clipboard "),
                subtitle=f"+{ev.elapsed_ms:.0f} ms | {ev.process_name or 'process'}",
                severity=ev.severity.value,
                mitre="T1115",
                layer=artifact_layer,
                details={"action": ev.action, "summary": ev.summary, "target": ev.target, "details": ev.details},
            )
            add_edge(_owner_node(ev.pid), nid, "clipboard", severity=ev.severity.value)

    # 8. YARA Signature Matches (Layer = detection_layer)
    for idx, ym in enumerate(summary.yara_matches[:20], start=1):
        rname = str(ym.get("rule_name") or f"YARA_{idx}")
        tgt = str(ym.get("target") or "")
        nid = _stable_id("yara", f"{rname}|{tgt}|{ym.get('source_type', 'file')}")
        sev = str(ym.get("severity") or "HIGH").upper()
        mitre = str(ym.get("mitre_id") or "T1027")
        add_node(
            nid,
            kind="yara",
            label=rname,
            subtitle=f"YARA [{ym.get('source_type', 'file')}] {mitre}",
            severity=sev,
            mitre=mitre,
            layer=detection_layer,
            details=dict(ym),
        )
        parent = file_node_by_path.get(tgt.lower()) or _owner_node(None)
        add_edge(parent, nid, "YARA match", severity=sev)

    # 9. Kill-Switch Node (if triggered)
    if summary.kill_switch and summary.kill_switch.triggered:
        ks = summary.kill_switch
        add_node(
            "killswitch",
            kind="killswitch",
            label="KILL-SWITCH ENGAGED",
            subtitle=f"{ks.action_taken} @ +{ks.elapsed_ms:.0f} ms",
            severity="CRITICAL",
            mitre="T1562.001",
            layer=detection_layer,
            details={
                "reason": ks.reason,
                "action_taken": ks.action_taken,
                "offending_pid": ks.offending_pid,
                "remediated_policies": ks.remediated_policies,
                "timestamp_iso": ks.timestamp_iso,
            },
        )
        add_edge(_owner_node(ks.offending_pid), "killswitch", "tamper -> killed", severity="CRITICAL")

    # Compute deterministic layered (x, y) layout so nodes never overlap
    layers: dict[int, list[dict[str, Any]]] = {}
    for nd in nodes:
        layers.setdefault(int(nd["layer"]), []).append(nd)

    col_spacing = 310
    row_spacing = 104
    for layer_idx in sorted(layers.keys()):
        col_nodes = layers[layer_idx]
        total_h = (len(col_nodes) - 1) * row_spacing
        start_y = -total_h / 2.0
        for r_idx, nd in enumerate(col_nodes):
            nd["x"] = round(layer_idx * col_spacing + 60.0, 1)
            nd["y"] = round(start_y + r_idx * row_spacing + 320.0, 1)

    hits_compact = [
        {
            "rule_id": h.rule_id,
            "title": h.title,
            "tier": h.verdict_tier.value,
            "score_delta": h.score_delta,
            "mitre_id": h.mitre_id,
            "evidence": _short(h.evidence, 160),
        }
        for h in summary.heuristic_hits[:30]
    ]

    return {
        "session_id": summary.session_id,
        "target_name": target_name,
        "verdict": summary.final_verdict.value,
        "score": summary.final_score,
        "verdict_reason": summary.verdict_reason,
        "duration_ms": round(summary.duration_ms, 1),
        "is_sandbox": summary.is_sandbox,
        "is_admin": summary.is_admin,
        "mitre_ids": mitre_all,
        "pcap_path": summary.pcap_path,
        "heuristic_hits": hits_compact,
        "nodes": nodes,
        "edges": edges,
    }


def build_behavior_graph_html(summary: SessionSummary) -> str:
    """Render a self-contained, zero-CDN offline interactive HTML behavior graph."""
    graph_data = build_behavior_graph(summary)
    safe_json = (
        json.dumps(graph_data, ensure_ascii=False)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    title_text = f"VoidBox Behavior Graph - {graph_data['target_name']} [{graph_data['verdict']}]"
    title_esc = (
        title_text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title_esc}</title>
<style>
:root {{
  --bg: #0e1117; --surface: #151a23; --surface-alt: #1b2130; --border: #262f40;
  --text: #e6e9ef; --muted: #8b95a7; --accent: #3b82f6;
  --good: #22c55e; --warn: #f59e0b; --danger: #ef4444; --purple: #a855f7; --cyan: #06b6d4;
}}
[data-theme="oled"] {{
  --bg: #000000; --surface: #070709; --surface-alt: #111116; --border: #20202a;
  --text: #f3f4f6; --muted: #8e95a5;
}}
[data-theme="light"] {{
  --bg: #f3f5f8; --surface: #ffffff; --surface-alt: #eef2f6; --border: #d0d7de;
  --text: #0f172a; --muted: #475569; --accent: #2563eb;
  --good: #16a34a; --warn: #d97706; --danger: #dc2626; --purple: #7c3aed; --cyan: #0891b2;
}}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; height: 100%; overflow: hidden; background: var(--bg); color: var(--text); font-family: "Segoe UI", Inter, system-ui, sans-serif; font-size: 13px; }}
#app {{ display: flex; flex-direction: column; height: 100%; }}
header {{
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  padding: 10px 14px; background: var(--surface); border-bottom: 1px solid var(--border);
}}
.brand {{ font-weight: 700; font-size: 15px; letter-spacing: 0.3px; }}
.pill {{
  padding: 3px 10px; border-radius: 5px; font-weight: 700; font-family: Consolas, monospace; font-size: 12px;
  border: 1px solid var(--border); background: var(--surface-alt);
}}
.pill.CLEAN, .pill.GOOD {{ color: var(--good); border-color: var(--good); }}
.pill.SUSPICIOUS {{ color: var(--warn); border-color: var(--warn); }}
.pill.MALICIOUS, .pill.DANGEROUS, .pill.KILLED {{ color: var(--danger); border-color: var(--danger); }}
.mitre-bar {{ display: flex; gap: 5px; flex-wrap: wrap; }}
.mitre-tag {{ font-size: 11px; font-family: Consolas, monospace; padding: 2px 6px; border-radius: 4px; background: var(--surface-alt); border: 1px solid var(--border); color: var(--accent); }}
.spacer {{ flex: 1; }}
input[type="search"] {{
  background: var(--surface-alt); color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 5px 10px; width: 210px; outline: none;
}}
input[type="search"]:focus {{ border-color: var(--accent); }}
button {{
  background: var(--surface-alt); color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 5px 10px; cursor: pointer; font-size: 12px;
}}
button:hover {{ border-color: var(--accent); }}
button.active {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
.filters {{
  display: flex; align-items: center; gap: 6px; flex-wrap: wrap;
  padding: 6px 14px; background: var(--surface); border-bottom: 1px solid var(--border);
}}
.filter-chip {{ display: inline-flex; align-items: center; gap: 5px; font-size: 12px; padding: 3px 8px; border-radius: 999px; }}
.dot {{ width: 8px; height: 8px; border-radius: 50%; display: inline-block; }}
main {{ display: flex; flex: 1; min-height: 0; position: relative; }}
#canvas-wrap {{ flex: 1; position: relative; overflow: hidden; cursor: grab; background:
  radial-gradient(circle, var(--border) 1px, transparent 1px); background-size: 24px 24px; }}
#canvas-wrap.grabbing {{ cursor: grabbing; }}
svg#graph {{ width: 100%; height: 100%; display: block; user-select: none; }}
.edge-path {{ fill: none; stroke: var(--muted); stroke-width: 1.6; opacity: 0.65; transition: opacity 0.15s; }}
.edge-path.sev-HIGH, .edge-path.sev-CRITICAL {{ stroke: var(--danger); opacity: 0.85; }}
.edge-path.sev-MEDIUM {{ stroke: var(--warn); opacity: 0.8; }}
.edge-path.highlighted {{ stroke-width: 2.8; opacity: 1; }}
.edge-path.dimmed {{ opacity: 0.15; }}
.edge-label {{ font-size: 10px; fill: var(--muted); font-family: Consolas, monospace; pointer-events: none; }}
.node-group {{ cursor: pointer; }}
.node-group.dimmed {{ opacity: 0.22; }}
.node-rect {{ fill: var(--surface); stroke-width: 1.8; rx: 8; ry: 8; filter: drop-shadow(0 2px 6px rgba(0,0,0,0.22)); }}
.node-group.selected .node-rect {{ stroke-width: 3; }}
.node-title {{ font-size: 12px; font-weight: 600; fill: var(--text); pointer-events: none; }}
.node-sub {{ font-size: 10px; fill: var(--muted); font-family: Consolas, monospace; pointer-events: none; }}
.node-badge {{ font-size: 9px; font-weight: 700; font-family: Consolas, monospace; pointer-events: none; }}
aside#inspector {{
  width: 340px; max-width: 40vw; background: var(--surface); border-left: 1px solid var(--border);
  display: flex; flex-direction: column; overflow: hidden;
}}
.insp-head {{ padding: 12px 14px; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
.insp-body {{ padding: 12px 14px; overflow-y: auto; flex: 1; }}
.kv {{ margin-bottom: 10px; }}
.kv-k {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 2px; }}
.kv-v {{ font-family: Consolas, monospace; font-size: 12px; word-break: break-all; background: var(--surface-alt); padding: 6px 8px; border-radius: 5px; border: 1px solid var(--border); }}
.stat-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin-bottom: 12px; }}
.stat-card {{ background: var(--surface-alt); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; }}
.stat-num {{ font-size: 18px; font-weight: 700; font-family: Consolas, monospace; }}
.stat-lbl {{ font-size: 11px; color: var(--muted); }}
.hit-item {{ background: var(--surface-alt); border: 1px solid var(--border); border-left: 3px solid var(--warn); border-radius: 5px; padding: 7px 9px; margin-bottom: 7px; }}
.hit-item.DANGEROUS, .hit-item.KILLED {{ border-left-color: var(--danger); }}
.hint {{ position: absolute; bottom: 10px; left: 12px; font-size: 11px; color: var(--muted); background: var(--surface); padding: 4px 9px; border-radius: 5px; border: 1px solid var(--border); pointer-events: none; }}
</style>
</head>
<body>
<div id="app">
  <header>
    <span class="brand">VoidBox Behavior Graph</span>
    <span id="verdict-pill" class="pill">IDLE</span>
    <span id="score-label" class="pill">Score: 0</span>
    <div id="mitre-bar" class="mitre-bar"></div>
    <div class="spacer"></div>
    <input id="search-input" type="search" placeholder="Search node, PID, domain, rule..." />
    <button id="btn-fit">Fit View</button>
    <button id="btn-reset-zoom">Reset Zoom</button>
    <button id="btn-reset">Reset Layout</button>
    <button id="btn-theme">Theme: Dark</button>
  </header>
  <div id="filters" class="filters"></div>
  <main>
    <div id="canvas-wrap">
      <svg id="graph">
        <defs>
          <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#8b95a7"></path>
          </marker>
          <marker id="arrow-danger" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444"></path>
          </marker>
        </defs>
        <g id="viewport">
          <g id="edges-layer"></g>
          <g id="nodes-layer"></g>
        </g>
      </svg>
      <div class="hint">Scroll: zoom | Drag background: pan | Drag node: move | Click node: inspect</div>
    </div>
    <aside id="inspector">
      <div class="insp-head">
        <strong id="insp-title">Session Overview</strong>
        <button id="btn-copy-json" style="display:none;">Copy JSON</button>
      </div>
      <div id="insp-body" class="insp-body"></div>
    </aside>
  </main>
</div>

<script>
const GRAPH = {safe_json};
const NODE_W = 228, NODE_H = 66;
const KIND_META = {{
  target:     {{ label: "Target",     color: "#3b82f6" }},
  process:    {{ label: "Processes",  color: "#60a5fa" }},
  file:       {{ label: "Files",      color: "#22c55e" }},
  registry:   {{ label: "Registry",   color: "#f59e0b" }},
  network:    {{ label: "Network/SNI",color: "#06b6d4" }},
  dns:        {{ label: "DNS",        color: "#14b8a6" }},
  clipboard:  {{ label: "Clipboard",  color: "#f97316" }},
  yara:       {{ label: "YARA",       color: "#a855f7" }},
  killswitch: {{ label: "Kill-Switch",color: "#ef4444" }},
}};
const SEV_STROKE = {{
  CRITICAL: "#ef4444", HIGH: "#f87171", MEDIUM: "#f59e0b", LOW: "#60a5fa", GOOD: "#22c55e", INFO: "#475569"
}};

const state = {{
  tx: 40, ty: 40, scale: 1,
  selectedId: null,
  search: "",
  activeKinds: new Set(Object.keys(KIND_META)),
  positions: {{}},
  themeIdx: 0,
}};
const THEMES = [
  {{ id: "dark", label: "Theme: Dark" }},
  {{ id: "oled", label: "Theme: OLED" }},
  {{ id: "light", label: "Theme: Light" }},
];

const svg = document.getElementById("graph");
const viewport = document.getElementById("viewport");
const edgesLayer = document.getElementById("edges-layer");
const nodesLayer = document.getElementById("nodes-layer");
const wrap = document.getElementById("canvas-wrap");
const inspTitle = document.getElementById("insp-title");
const inspBody = document.getElementById("insp-body");
const btnCopyJson = document.getElementById("btn-copy-json");

function resetPositions() {{
  GRAPH.nodes.forEach(n => {{ state.positions[n.id] = {{ x: n.x, y: n.y }}; }});
}}
resetPositions();

function esc(s) {{
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}}

function applyTransform() {{
  viewport.setAttribute("transform", `translate(${{state.tx}},${{state.ty}}) scale(${{state.scale}})`);
}}

function initHeader() {{
  const vp = document.getElementById("verdict-pill");
  vp.textContent = GRAPH.verdict;
  vp.className = "pill " + GRAPH.verdict;
  document.getElementById("score-label").textContent = "Score: " + GRAPH.score;
  const mb = document.getElementById("mitre-bar");
  (GRAPH.mitre_ids || []).slice(0, 8).forEach(m => {{
    const s = document.createElement("span");
    s.className = "mitre-tag";
    s.textContent = m;
    mb.appendChild(s);
  }});

  const counts = {{}};
  GRAPH.nodes.forEach(n => {{ counts[n.kind] = (counts[n.kind] || 0) + 1; }});
  const flt = document.getElementById("filters");
  Object.entries(KIND_META).forEach(([k, meta]) => {{
    if (!counts[k]) return;
    const btn = document.createElement("button");
    btn.className = "filter-chip active";
    btn.innerHTML = `<span class="dot" style="background:${{meta.color}}"></span>${{meta.label}} (${{counts[k]}})`;
    btn.onclick = () => {{
      if (state.activeKinds.has(k)) {{ state.activeKinds.delete(k); btn.classList.remove("active"); }}
      else {{ state.activeKinds.add(k); btn.classList.add("active"); }}
      render();
    }};
    flt.appendChild(btn);
  }});
}}

function isNodeVisible(n) {{
  if (!state.activeKinds.has(n.kind)) return false;
  if (!state.search) return true;
  const q = state.search.toLowerCase();
  const blob = (n.full_label + " " + n.subtitle + " " + n.mitre + " " + JSON.stringify(n.details)).toLowerCase();
  return blob.includes(q);
}}

function makeCurve(sx, sy, tx, ty) {{
  const dx = Math.max(45, Math.abs(tx - sx) * 0.5);
  return `M ${{sx}} ${{sy}} C ${{sx + dx}} ${{sy}}, ${{tx - dx}} ${{ty}}, ${{tx}} ${{ty}}`;
}}

function render() {{
  edgesLayer.innerHTML = "";
  nodesLayer.innerHTML = "";

  const visibleIds = new Set(GRAPH.nodes.filter(isNodeVisible).map(n => n.id));
  const connectedToSel = new Set();
  if (state.selectedId) {{
    connectedToSel.add(state.selectedId);
    GRAPH.edges.forEach(e => {{
      if (e.source === state.selectedId) connectedToSel.add(e.target);
      if (e.target === state.selectedId) connectedToSel.add(e.source);
    }});
  }}

  // Edges
  GRAPH.edges.forEach(e => {{
    if (!visibleIds.has(e.source) || !visibleIds.has(e.target)) return;
    const sp = state.positions[e.source], tp = state.positions[e.target];
    if (!sp || !tp) return;
    const sx = sp.x + NODE_W, sy = sp.y + NODE_H / 2;
    const tx = tp.x, ty = tp.y + NODE_H / 2;
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    const isHi = state.selectedId && (e.source === state.selectedId || e.target === state.selectedId);
    const isDim = state.selectedId && !isHi;
    path.setAttribute("d", makeCurve(sx, sy, tx, ty));
    path.setAttribute("class", `edge-path sev-${{e.severity}} ${{isHi ? "highlighted" : ""}} ${{isDim ? "dimmed" : ""}}`);
    path.setAttribute("marker-end", (e.severity === "CRITICAL" || e.severity === "HIGH") ? "url(#arrow-danger)" : "url(#arrow)");
    edgesLayer.appendChild(path);

    const lbl = document.createElementNS("http://www.w3.org/2000/svg", "text");
    lbl.setAttribute("x", (sx + tx) / 2);
    lbl.setAttribute("y", (sy + ty) / 2 - 5);
    lbl.setAttribute("text-anchor", "middle");
    lbl.setAttribute("class", "edge-label");
    lbl.textContent = e.label;
    edgesLayer.appendChild(lbl);
  }});

  // Nodes
  GRAPH.nodes.forEach(n => {{
    if (!visibleIds.has(n.id)) return;
    const pos = state.positions[n.id];
    const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
    const isSel = state.selectedId === n.id;
    const isDim = state.selectedId && !connectedToSel.has(n.id);
    g.setAttribute("class", `node-group ${{isSel ? "selected" : ""}} ${{isDim ? "dimmed" : ""}}`);
    g.setAttribute("transform", `translate(${{pos.x}},${{pos.y}})`);

    const kindColor = (KIND_META[n.kind] || {{ color: "#60a5fa" }}).color;
    const stroke = (n.severity === "CRITICAL" || n.severity === "HIGH" || n.severity === "MEDIUM")
      ? (SEV_STROKE[n.severity] || kindColor) : kindColor;

    const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    rect.setAttribute("width", NODE_W);
    rect.setAttribute("height", NODE_H);
    rect.setAttribute("class", "node-rect");
    rect.setAttribute("stroke", stroke);
    g.appendChild(rect);

    const accentBar = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    accentBar.setAttribute("x", 0); accentBar.setAttribute("y", 0);
    accentBar.setAttribute("width", 5); accentBar.setAttribute("height", NODE_H);
    accentBar.setAttribute("rx", 3); accentBar.setAttribute("fill", stroke);
    g.appendChild(accentBar);

    const badge = document.createElementNS("http://www.w3.org/2000/svg", "text");
    badge.setAttribute("x", 14); badge.setAttribute("y", 17);
    badge.setAttribute("class", "node-badge");
    badge.setAttribute("fill", kindColor);
    badge.textContent = ((KIND_META[n.kind] || {{ label: n.kind }}).label.toUpperCase()) + (n.mitre ? " | " + n.mitre : "");
    g.appendChild(badge);

    const title = document.createElementNS("http://www.w3.org/2000/svg", "text");
    title.setAttribute("x", 14); title.setAttribute("y", 36);
    title.setAttribute("class", "node-title");
    title.textContent = n.label;
    g.appendChild(title);

    const sub = document.createElementNS("http://www.w3.org/2000/svg", "text");
    sub.setAttribute("x", 14); sub.setAttribute("y", 54);
    sub.setAttribute("class", "node-sub");
    sub.textContent = n.subtitle;
    g.appendChild(sub);

    // Node drag & click
    g.addEventListener("mousedown", ev => {{
      ev.stopPropagation();
      const startX = ev.clientX, startY = ev.clientY;
      const origX = pos.x, origY = pos.y;
      let moved = false;
      function onMove(mv) {{
        const dx = (mv.clientX - startX) / state.scale;
        const dy = (mv.clientY - startY) / state.scale;
        if (Math.abs(dx) > 3 || Math.abs(dy) > 3) moved = true;
        pos.x = origX + dx; pos.y = origY + dy;
        render();
      }}
      function onUp() {{
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", onUp);
        if (!moved) selectNode(n.id);
      }}
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    }});

    nodesLayer.appendChild(g);
  }});
}}

function selectNode(id) {{
  state.selectedId = (state.selectedId === id) ? null : id;
  render();
  renderInspector();
}}

function renderInspector() {{
  if (!state.selectedId) {{
    inspTitle.textContent = "Session Overview";
    btnCopyJson.style.display = "none";
    const hitsHtml = (GRAPH.heuristic_hits || []).map(h =>
      `<div class="hit-item ${{esc(h.tier)}}"><strong>${{esc(h.rule_id)}}</strong> ${{h.mitre_id ? `<span class="mitre-tag">${{esc(h.mitre_id)}}</span>` : ""}} (+${{h.score_delta}})<div style="color:var(--muted);font-size:11px;margin-top:3px;">${{esc(h.evidence || h.title)}}</div></div>`
    ).join("") || `<div style="color:var(--muted)">No heuristic alerts triggered.</div>`;
    inspBody.innerHTML = `
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-num">${{GRAPH.nodes.length}}</div><div class="stat-lbl">Graph Nodes</div></div>
        <div class="stat-card"><div class="stat-num">${{GRAPH.edges.length}}</div><div class="stat-lbl">Connections</div></div>
        <div class="stat-card"><div class="stat-num">${{GRAPH.score}}</div><div class="stat-lbl">Risk Score</div></div>
        <div class="stat-card"><div class="stat-num">${{(GRAPH.duration_ms / 1000).toFixed(1)}}s</div><div class="stat-lbl">Duration</div></div>
      </div>
      <div class="kv"><div class="kv-k">Target</div><div class="kv-v">${{esc(GRAPH.target_name)}}</div></div>
      <div class="kv"><div class="kv-k">Verdict Reason</div><div class="kv-v">${{esc(GRAPH.verdict_reason || "No suspicious activity")}}</div></div>
      <div class="kv"><div class="kv-k">Session ID</div><div class="kv-v">${{esc(GRAPH.session_id)}}</div></div>
      ${{GRAPH.pcap_path ? `<div class="kv"><div class="kv-k">PCAP-Lite Artifact</div><div class="kv-v">${{esc(GRAPH.pcap_path)}}</div></div>` : ""}}
      <div class="kv"><div class="kv-k">Triggered Heuristics (${{(GRAPH.heuristic_hits || []).length}})</div>${{hitsHtml}}</div>
    `;
    return;
  }}

  const node = GRAPH.nodes.find(n => n.id === state.selectedId);
  if (!node) return;
  inspTitle.textContent = node.full_label;
  btnCopyJson.style.display = "inline-block";
  btnCopyJson.onclick = () => navigator.clipboard && navigator.clipboard.writeText(JSON.stringify(node, null, 2));

  let html = `
    <div class="kv"><div class="kv-k">Type / Severity</div><div class="kv-v">${{esc(node.kind.toUpperCase())}} | ${{esc(node.severity)}}${{node.mitre ? " | MITRE " + esc(node.mitre) : ""}}</div></div>
    <div class="kv"><div class="kv-k">Summary</div><div class="kv-v">${{esc(node.subtitle)}}</div></div>
  `;
  Object.entries(node.details || {{}}).forEach(([k, v]) => {{
    if (v === "" || v === null || (Array.isArray(v) && !v.length)) return;
    const valStr = typeof v === "object" ? JSON.stringify(v, null, 2) : String(v);
    html += `<div class="kv"><div class="kv-k">${{esc(k)}}</div><div class="kv-v">${{esc(valStr)}}</div></div>`;
  }});
  inspBody.innerHTML = html;
}}

function fitView() {{
  const visible = GRAPH.nodes.filter(isNodeVisible);
  if (!visible.length) return;
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  visible.forEach(n => {{
    const p = state.positions[n.id];
    minX = Math.min(minX, p.x); minY = Math.min(minY, p.y);
    maxX = Math.max(maxX, p.x + NODE_W); maxY = Math.max(maxY, p.y + NODE_H);
  }});
  const rect = wrap.getBoundingClientRect();
  const pad = 50;
  const sx = (rect.width - pad * 2) / Math.max(1, maxX - minX);
  const sy = (rect.height - pad * 2) / Math.max(1, maxY - minY);
  state.scale = Math.max(0.25, Math.min(1.25, Math.min(sx, sy)));
  state.tx = (rect.width - (maxX - minX) * state.scale) / 2 - minX * state.scale;
  state.ty = (rect.height - (maxY - minY) * state.scale) / 2 - minY * state.scale;
  applyTransform();
}}

// Pan & Zoom
wrap.addEventListener("mousedown", ev => {{
  if (ev.target !== svg && ev.target !== wrap) return;
  if (state.selectedId) {{ state.selectedId = null; render(); renderInspector(); }}
  wrap.classList.add("grabbing");
  const sx = ev.clientX - state.tx, sy = ev.clientY - state.ty;
  function onMove(mv) {{ state.tx = mv.clientX - sx; state.ty = mv.clientY - sy; applyTransform(); }}
  function onUp() {{ wrap.classList.remove("grabbing"); window.removeEventListener("mousemove", onMove); window.removeEventListener("mouseup", onUp); }}
  window.addEventListener("mousemove", onMove);
  window.addEventListener("mouseup", onUp);
}});

wrap.addEventListener("wheel", ev => {{
  ev.preventDefault();
  const rect = wrap.getBoundingClientRect();
  const mx = ev.clientX - rect.left, my = ev.clientY - rect.top;
  const factor = ev.deltaY < 0 ? 1.12 : 0.89;
  const nextScale = Math.max(0.2, Math.min(2.5, state.scale * factor));
  state.tx = mx - (mx - state.tx) * (nextScale / state.scale);
  state.ty = my - (my - state.ty) * (nextScale / state.scale);
  state.scale = nextScale;
  applyTransform();
}}, {{ passive: false }});

document.getElementById("search-input").addEventListener("input", ev => {{ state.search = ev.target.value.trim(); render(); }});
document.getElementById("btn-fit").onclick = fitView;
document.getElementById("btn-reset-zoom").onclick = () => {{ state.scale = 1; applyTransform(); }};
document.getElementById("btn-reset").onclick = () => {{ resetPositions(); render(); fitView(); }};
document.getElementById("btn-theme").onclick = ev => {{
  state.themeIdx = (state.themeIdx + 1) % THEMES.length;
  document.documentElement.setAttribute("data-theme", THEMES[state.themeIdx].id);
  ev.target.textContent = THEMES[state.themeIdx].label;
}};

initHeader();
render();
renderInspector();
setTimeout(fitView, 30);
</script>
</body>
</html>
"""
