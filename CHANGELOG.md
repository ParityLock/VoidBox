# Changelog

All notable changes to VoidBox are documented in this file.

## [1.1.0] - 2026-11-30

### Added
- **MITRE ATT&CK Technique Mapping**: Mapped ATT&CK technique IDs and tactics (e.g., `T1059.001`, `T1547.001`, `T1562.001`, `T1486`, `T1055`, `T1003.001`) across all suspicious and dangerous rules in `RULES_CATALOG`, displayed in the GUI (`Triggered Heuristic Rules` and `Rules` reference dialog) and exported reports.
- **External JSON/YAML Community Rules**: Added `voidbox/core/custom_rules.py` and `rules/community_rules.json` so analysts can contribute new behavioral detections (Certutil decode, MSHTA inline script, crypto wallet targeting, clipboard hijacking, BITS persistence) without editing Python code.
- **Defanged IOCs & Copy AI Prompt**: Added `defang_url`, `defang_ip`, `defang_domain`, `extract_defanged_iocs`, a `Defanged IOCs (Safe to Share)` section in `AI_Analysis_Report.md`, and a strictly size-capped **Copy AI Prompt** button in Quick Actions for instant LLM triage.
- **Animated README Demo**: Added `assets/demo.gif` showing live escalation from `GOOD` to `DANGEROUS` and Self-Protect `KILLED`.

## [1.0.0] - 2026-11-29

### Added
- **Pre-Armed Suspended Launch (`t = 0 ms`)**: Arms all monitors, snapshots, and Windows Firewall rules before spawning targets with `CreateProcessW(CREATE_SUSPENDED)` inside a Win32 Job Object with I/O Completion Port notifications.
- **Process Tree & File/Registry Monitors**: Native ctypes `JobObjectManager`, overlapped `ReadDirectoryChangesW` (Temp, AppData, Startup, Desktop, target dir), and async `RegNotifyChangeKeyValue` (Run, RunOnce, Winlogon, IFEO, System Policies).
- **Network, DNS & Firewall Control**: Live socket tracking, Windows DNS cache diffing, per-executable outbound blocking on start, strict sandbox outbound lockdown, per-IP firewall blacklisting (`VoidBox_Block_*`) with active TCP socket termination via `iphlpapi.SetTcpEntry`.
- **Memory Strings Dumper & Anti-VM/ETW Monitor**: Pure-ctypes `VirtualQueryEx`/`ReadProcessMemory` IOC extractor (URLs, IPs, webhooks, commands, registry/file paths, suspicious APIs, evasion strings) plus sleep-stalling detection and `wevtutil` tailing for PowerShell 4104, Sysmon, Defender, and DNS Client logs.
- **Win+R ClickFix Deobfuscator**: Static pre-flight decoding of caret (`^`) escaping, PowerShell backticks, `-enc`/`FromBase64String` UTF-16LE/UTF-8 payloads, URLs, and LOLBins before execution.
- **Live Heuristic Verdict Engine**: Dynamic `GOOD -> SUSPICIOUS -> DANGEROUS -> KILLED` scoring with 28 concrete rules, transition timeline, and benign browser/firewall noise suppression.
- **Self-Protection & Active Kill-Switch**: Detects `DisableTaskMgr`/`DisableRegistryTools`/`DisableCMD` tampering, process killer commands (`taskkill` against TaskMgr or VoidBox), and protected file tampering; freezes via `NtSuspendProcess`, captures emergency memory dump, terminates the Job Object tree, and auto-remediates sabotaged HKCU policies.
- **Tamper-Resistant Persistence & AI Reports**: Real-time `FILE_SHARE_READ`-locked `events.jsonl` stream plus token-efficient `AI_Analysis_Report.md` and `report.json` mirrored to `Downloads` and `SandboxShare\Reports`.
- **Windows Sandbox Automation**: `.wsb` generator (`Sandbox_Runner.wsb`), `setup_and_launch_sandbox.bat`, and standalone PyInstaller `--onefile` UAC-elevated `VoidBox.exe` build pipeline.
