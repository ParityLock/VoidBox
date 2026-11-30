<p align="center">
  <img src="assets/logo.png" alt="VoidBox Logo" width="128" height="128" />
</p>

<h1 align="center">VoidBox</h1>

<p align="center">
  <strong>Turn built-in Windows Sandbox into a lightweight, AI-ready behavioral malware analysis lab.</strong>
</p>

<p align="center">
  <a href="https://github.com/ParityLock/VoidBox/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ParityLock/VoidBox/ci.yml?branch=main&label=CI&style=flat-square" alt="CI Status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square" alt="MIT License" /></a>
  <a href="https://github.com/ParityLock/VoidBox/releases"><img src="https://img.shields.io/github/v/release/ParityLock/VoidBox?style=flat-square&color=38bdf8" alt="Latest Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-0078d4?style=flat-square" alt="Windows 10/11" />
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776ab?style=flat-square" alt="Python 3.10+" />
</p>

---

**VoidBox** is an open-source dynamic behavioral analyzer inspired by Any.Run and built natively for **Windows Sandbox**. It arms all Win32 monitors and firewall rules *before* the target executes its first instruction (`CREATE_SUSPENDED` + Win32 Job Object IOCP), scores behavior live (`GOOD` -> `SUSPICIOUS` -> `DANGEROUS` -> `KILLED`), protects itself and Task Manager against tampering, and streams tamper-resistant logs plus token-efficient **AI-ready Markdown/JSON reports** directly back to your host machine in real time.

<p align="center">
  <img src="assets/screenshots/main_window.png" alt="VoidBox Dark GUI Screenshot" width="100%" />
</p>

## Key Capabilities

| Module | What It Does |
| :--- | :--- |
| **Pre-Armed Suspended Launch (`t = 0 ms`)** | Captures Before-Snapshot, arms all monitors and Windows Firewall blocks, spawns the target via `CreateProcessW(CREATE_SUSPENDED)`, attaches it to a Win32 Job Object with I/O Completion Port notifications, and only then calls `ResumeThread`. |
| **Process Tree Tracking** | Captures instant kernel `NEW_PROCESS` / `EXIT_PROCESS` events (including 15 ms ephemeral `cmd.exe` / `powershell.exe` bursts) enriched with full command lines and parent-child lineage. |
| **Network, DNS & Firewall Control** | Tracks active TCP/UDP sockets, diffs the Windows DNS cache (`DnsGetCacheDataTable`), supports **Block ALL Outbound on Start** (per-target + spawned children) and **Strict Sandbox Lockdown**, plus live **per-IP firewall blacklisting** (`VoidBox_Block_*`) with immediate TCP socket termination (`SetTcpEntry`). |
| **File & Registry Watchdogs** | Native overlapped `ReadDirectoryChangesW` (`%TEMP%`, `%APPDATA%`, Startup, Desktop, target folder) with dropped-executable and ransomware burst alerts, plus async `RegNotifyChangeKeyValue` on `Run`, `RunOnce`, `Winlogon`, `IFEO`, and System Policies. |
| **Memory Strings Dumper & Anti-VM/ETW** | Pure-ctypes `VirtualQueryEx` / `ReadProcessMemory` scanner extracting URLs, IPs, Discord/Telegram webhooks, commands, registry/file paths, injection APIs, and anti-VM strings. Includes sleep-stalling detection and `wevtutil` tailing for PowerShell 4104, Sysmon, Defender, and DNS logs. |
| **Win+R (ClickFix) Deobfuscator** | Dedicated mode for analyzing raw `Win+R` social-engineering commands. Statically strips `^` carets and PowerShell backticks, decodes `-enc` / `FromBase64String` (UTF-16LE & UTF-8), extracts URLs/LOLBins before detonation, and runs them inside the Job Object. |
| **MITRE ATT&CK & Community Rules** | Maps ATT&CK technique IDs (`T1059.001`, `T1547.001`, `T1562.001`, `T1055`, `T1486`, etc.) across all detections and loads external JSON/YAML rules from [`rules/community_rules.json`](rules/community_rules.json) and `%LOCALAPPDATA%\VoidBox\rules\`. |
| **YARA Rule Scanning** | Built-in pure-Python YARA-compatible scanner (with automatic `yara-python` acceleration if installed) loading `.yar`/`.yara` signatures from [`rules/yara/`](rules/yara/voidbox_builtin.yar) and `%LOCALAPPDATA%\VoidBox\rules\yara\` to scan targets, dropped staging executables, and extracted memory buffers. |
| **Driverless PCAP-Lite & TLS SNI** | Uses elevated Windows `SIO_RCVALL` raw IPv4 sockets (no Npcap/WinPcap drivers required) to extract plaintext TLS ClientHello SNI hostnames and HTTP `Host:` headers for deeper C2 inspection, streaming Wireshark-compatible `capture_lite.pcap` files into each session report folder. |
| **Self-Protect Kill-Switch** | Watches for `DisableTaskMgr` / `DisableRegistryTools` / `DisableCMD`, killer commands (`taskkill` against TaskMgr or VoidBox), and protected file tampering. On trigger: freezes via `NtSuspendProcess`, dumps memory, kills the Job Object tree, remediates HKCU policies, and logs the exact stop cause. |
| **Defanged IOCs & AI Triage Reports** | Streams `events.jsonl` live using Win32 `CreateFileW(FILE_SHARE_READ)` locking, exports `AI_Analysis_Report.md` (with safe defanged IOCs `hxxps://`, `1[.]2[.]3[.]4`) + `report.json`, and offers a bounded **Copy AI Prompt** button for instant LLM paste. |

## Architecture

```mermaid
flowchart LR
    Host["Host Machine\nC:\\SandboxShare"] <-->|"ReadOnly=false\nSamples & Live Reports"| Share["SandboxShare\n(Desktop)"]
    Dist["VoidBox.exe\n(ReadOnly=true)"] -->|"Hypervisor Protected"| VB["VoidBox Controller\n(Elevated Admin)"]
    VB -->|"CREATE_SUSPENDED\n+ Job Object IOCP"| Target["Target Process Tree\n(.exe / Script / Win+R)"]
    Target --> Mon["Native Win32 Monitors\nProcess | File | Registry\nNetwork/DNS | Memory | ETW"]
    Mon --> Bus["EventBus\n(FILE_SHARE_READ JSONL)"]
    Bus --> Heur["Live Heuristic Engine\nGOOD -> SUSPICIOUS -> DANGEROUS"]
    Bus --> Guard["Self-Protect Watchdog\nFreeze -> Dump -> Kill -> Remediate"]
    Bus --> Exp["AI Markdown & JSON Exporter"]
    Exp --> Share
```

Zero fragile third-party drivers or heavy runtimes: all low-level Windows APIs live in `voidbox/core/win32_native.py` using pure Python `ctypes` + `winreg`, with only `PyQt5` and `psutil` as external dependencies.

## Quick Start

### Option 1: 1-Click Release Bundle (Recommended, Zero Python Required)

1. Enable **Windows Sandbox** on Windows 10/11 Pro, Enterprise, or Education (elevated PowerShell, then reboot if prompted):
   ```powershell
   Enable-WindowsOptionalFeature -FeatureName "Containers-DisposableClientVM" -All -Online
   ```
2. Download `VoidBox-<version>-windows-x64.zip` from [Releases](https://github.com/ParityLock/VoidBox/releases) and extract it anywhere on your host.
3. Double-click **`setup_and_launch_sandbox.bat`** on your host PC.
   - On first run, it automatically creates `C:\SandboxShare\Samples` and `C:\SandboxShare\Reports`, generates `Sandbox_Runner.wsb`, and boots Windows Sandbox with `VoidBox.exe` mounted read-only.
4. Drop any suspicious file (`.exe`, `.ps1`, `.bat`, `.vbs`, `.js`, `.py`, etc.) into **`C:\SandboxShare\Samples`** on your host -- it appears immediately inside the Sandbox at `Desktop\SandboxShare\Samples`.
5. Pick the sample inside VoidBox (or switch to the **Win+R Command** tab to test ClickFix commands), click **Start Analysis**, and grab your live **`AI_Analysis_Report.md`** / **`report.json`** straight from **`C:\SandboxShare\Reports`** on your host.

#### What's Inside the Release ZIP & Shared Folders

| File / Folder | Where It Runs | Purpose |
| :--- | :--- | :--- |
| **`setup_and_launch_sandbox.bat`** | **Host PC (click this)** | Checks Windows Sandbox, creates `C:\SandboxShare\Samples` & `Reports`, generates `Sandbox_Runner.wsb`, and launches the VM. |
| **`run_in_sandbox.bat`** | **Inside Sandbox (auto)** | Internal helper started automatically by `.wsb` inside the VM to unblock and launch `VoidBox.exe`. Do not run manually on your host. |
| **`VoidBox.exe`** | **Inside Sandbox** | Standalone elevated GUI & behavioral engine (no Python required). |
| **`C:\SandboxShare\Samples\`** | **Host <-> Sandbox** | Drop zone for files you want to detonate and inspect. |
| **`C:\SandboxShare\Reports\`** | **Host <-> Sandbox** | Real-time output folder (`events.jsonl`, `AI_Analysis_Report.md`, `report.json`, memory dumps) that persists after Sandbox closes. |

> [!NOTE]
> **Always analyze untrusted samples inside Windows Sandbox** (look for the `[SANDBOX]` badge in the top-right corner of the GUI). Running VoidBox directly on a busy `[HOST]` OS will pick up background `%TEMP%` / browser / DNS noise from your everyday apps and can trigger false-positive file burst alerts.

### SmartScreen, VirusTotal & Verifying Releases

- **Windows SmartScreen warning:** `VoidBox.exe` is an unsigned open-source PyInstaller binary (it does not carry a paid commercial EV Code Signing certificate), so Windows SmartScreen will show *"Windows protected your PC"* on first launch. Click **More info -> Run anyway** only if you verified the release, or better yet, let `setup_and_launch_sandbox.bat` launch it strictly inside Windows Sandbox.
- **Occasional 1-2/68 VirusTotal false positives:** PyInstaller `--onefile` binaries combined with low-level Win32 analysis APIs (`CreateProcessW(CREATE_SUSPENDED)`, `ReadProcessMemory`, `NtSuspendProcess`) commonly trigger generic heuristic flags from minor AV engines.
- **Reproducible CI builds & SHA-256 verification:** Every official release archive is compiled transparently on GitHub-hosted runners via [`.github/workflows/release.yml`](.github/workflows/release.yml) directly from the public source tree, along with a matching `SHA256SUMS.txt`. You can verify the downloaded archive in PowerShell:
  ```powershell
  Get-FileHash .\VoidBox-v1.2.0-windows-x64.zip -Algorithm SHA256
  ```
- **Prefer zero binaries?** Run directly from readable source code using Option 2 below.

### Option 2: Run from Source (Python 3.10+)

```powershell
git clone https://github.com/ParityLock/VoidBox.git
cd VoidBox
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Launch Dark PyQt5 GUI
python main.py
```

### CLI & Automation Examples

```powershell
# Generate Sandbox_Runner.wsb for Windows Sandbox
python main.py --generate-wsb --share-dir C:\SandboxShare

# Run a headless behavioral capture against a file
python main.py --headless --target C:\SandboxShare\Samples\sample.exe --timeout 60 --block-net

# Statically deobfuscate and analyze a Win+R ClickFix command headlessly
python main.py --headless --winr "powershell -NoP -W Hidden -enc ..." --timeout 45 --block-net

# Build a standalone VoidBox.exe (--no-sign skips local self-signed cert)
pip install pyinstaller
python build_exe.py --no-sign
```

## Sample AI Analysis Report

VoidBox formats its output specifically so you can drop `AI_Analysis_Report.md` directly into Claude, Gemini, ChatGPT, or a local LLM without overflowing the clipboard or wasting context tokens on boilerplate.

See a real generated example in [examples/sample_ai_report.md](examples/sample_ai_report.md).

## Running Tests

```powershell
python -m unittest discover -s tests -v
```

## Security Disclaimer

VoidBox is designed strictly for **defensive security research, blue-team malware triage, and educational use**. Never detonate untrusted binaries directly on a production host OS. Read [SECURITY.md](SECURITY.md) before analyzing live samples.

## Roadmap

- [x] **MITRE ATT&CK Technique Mapping** (`T1059.001`, `T1547.001`, `T1055`, etc.) attached to every rule in `RULES_CATALOG`, displayed in GUI tables and exported reports *(v1.1.0)*.
- [x] **External JSON/YAML Heuristic Rules** (`rules/community_rules.json`) so the community can contribute new behavioral detections without editing Python code *(v1.1.0)*.
- [x] **Defanged IOC Export** (`hxxps://`, `1[.]2[.]3[.]4`) plus a bounded **Copy AI Prompt** button for instant triage paste into LLMs *(v1.1.0)*.
- [x] **YARA Rule Scanning** on target binaries, dropped executables, and extracted memory indicators *(v1.2.0)*.
- [x] **Driverless PCAP-Lite / TLS SNI Capture** (`capture_lite.pcap` + ClientHello SNI & HTTP Host extraction) for deeper C2 inspection *(v1.2.0)*.

## License

Released under the [MIT License](LICENSE).
