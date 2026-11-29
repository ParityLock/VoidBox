# Changelog

All notable changes to VoidBox are documented in this file.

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
