<p align="center">
  <img src="assets/logo.png" alt="VoidBox Logo" width="128" height="128" />
</p>

<h1 align="center">VoidBox</h1>

<p align="center">
  <strong>Lightweight user-mode dynamic behavioral analyzer built natively for Windows Sandbox.</strong>
</p>

<p align="center">
  <a href="https://github.com/ParityLock/VoidBox/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ParityLock/VoidBox/ci.yml?branch=main&label=CI&style=flat-square" alt="CI Status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square" alt="MIT License" /></a>
  <a href="https://github.com/ParityLock/VoidBox/releases"><img src="https://img.shields.io/github/v/release/ParityLock/VoidBox?style=flat-square&color=38bdf8" alt="Latest Release" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-0078d4?style=flat-square" alt="Windows 10/11" />
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776ab?style=flat-square" alt="Python 3.10+" />
</p>

---

**VoidBox** is an open-source, user-mode behavioral triage harness built around **Windows Sandbox** and native Win32 APIs (`ctypes` + `winreg`, zero kernel drivers, only `PyQt5` and `psutil` as external dependencies).

It arms all telemetry monitors and Windows Firewall blocks *before* target execution begins (`CreateProcessW(CREATE_SUSPENDED)` + Win32 Job Object I/O Completion Port), evaluates behavior live against MITRE ATT&CK-mapped heuristics and YARA rules, protects itself and Task Manager against tampering, and mirrors locked `events.jsonl`, `report.json`, `AI_Analysis_Report.md`, and `capture_lite.pcap` artifacts back to the host via `C:\SandboxShare\Reports`.

<p align="center">
  <img src="assets/screenshots/main_window.png" alt="VoidBox GUI Screenshot" width="100%" />
</p>

## Technical Specification

| Subsystem | Underlying Mechanism & Capabilities |
| :--- | :--- |
| **Pre-Armed Process Launch (`t = 0 ms`)** | Captures Before-Snapshot, arms monitors and firewall rules, launches the target via `CreateProcessW(CREATE_SUSPENDED)`, assigns it to a Job Object (`JOB_OBJECT_MSG_NEW_PROCESS` / `EXIT_PROCESS` over IOCP), and only then calls `ResumeThread`. |
| **Filesystem & Registry Watchdogs** | Overlapped `ReadDirectoryChangesW` across `%TEMP%`, `%APPDATA%`, Startup, Desktop, and target folders (with external `rules/allowlist.json` baseline filtering), plus async `RegNotifyChangeKeyValue` on `Run`, `RunOnce`, `Winlogon`, `IFEO`, and System Policies. |
| **Network, DNS, Firewall & PCAP-Lite** | Polls TCP/UDP tables, diffs `DnsGetCacheDataTable`, supports outbound per-executable blocking and strict sandbox lockdown via `netsh advfirewall`, enforces live IP blacklisting + active socket termination (`iphlpapi.SetTcpEntry`), and captures IPv4 TLS ClientHello SNI / HTTP `Host:` headers into Wireshark-compatible `capture_lite.pcap` (`LINKTYPE_RAW`) via elevated `SIO_RCVALL` raw sockets. |
| **Clipboard Clipper & ClickFix Watchdog** | Monitors `GetClipboardSequenceNumber` and attributes writes via `GetClipboardOwner` / `GetWindowThreadProcessId` to detect cryptocurrency wallet address swaps (BTC/ETH/TRX/XMR/LTC) and clipboard-staged ClickFix PowerShell/LOLBin payloads. |
| **Memory Scanner & YARA Engine** | Pure-`ctypes` `VirtualQueryEx` / `ReadProcessMemory` IOC extractor plus a built-in pure-Python YARA-compatible engine (auto-accelerated by `yara-python` when installed) scanning targets, dropped staging executables, and extracted memory buffers against [`rules/yara/voidbox_builtin.yar`](rules/yara/voidbox_builtin.yar) and `%LOCALAPPDATA%\VoidBox\rules\yara\`. |
| **Win+R (ClickFix) Pre-Flight Parser** | Statically strips `^` carets and backticks, decodes `-enc` / `FromBase64String` (UTF-16LE and UTF-8), extracts URLs and LOLBins prior to detonation, and runs the command inside the Job Object. |
| **Self-Protect Kill-Switch** | Detects `DisableTaskMgr` / `DisableRegistryTools` / `DisableCMD` tampering, killer commands (`taskkill`), and protected file modifications; suspends via `NtSuspendProcess`, dumps memory, calls `TerminateJobObject`, and remediates HKCU policies. |
| **External Rules, Allowlist & Exports** | Loads community rules from [`rules/community_rules.json`](rules/community_rules.json), baseline OS noise exclusions from [`rules/allowlist.json`](rules/allowlist.json), streams `CreateFileW(FILE_SHARE_READ)`-locked `events.jsonl`, and exports structured JSON + Markdown reports with defanged IOCs (`hxxps://`, `1[.]2[.]3[.]4`). |
| **Context Menu Hash Lookup & Themes** | Optional Windows Explorer file context menu (`install_vt_context_menu.bat`) launching compact hash-check windows (`--vt-check`, up to 5 files, folders ignored) with local SHA-256, optional VT API v3 detection ring, and 1-click lookups on VirusTotal / MalwareBazaar / Hybrid Analysis. UI supports **Dark (Legacy)** (default), **Full Dark (OLED)**, and **Light** under `Settings -> Themes`. |

## Architecture

```mermaid
flowchart LR
    Host["Host Machine\nC:\\SandboxShare"] <-->|"ReadOnly=false\nSamples & Live Reports"| Share["SandboxShare\n(Desktop)"]
    Dist["VoidBox.exe\n(ReadOnly=true)"] -->|"Hypervisor Protected"| VB["VoidBox Controller\n(Elevated Admin)"]
    VB -->|"CREATE_SUSPENDED\n+ Job Object IOCP"| Target["Target Process Tree\n(.exe / Script / Win+R)"]
    Target --> Mon["Win32 Monitors\nProcess | File | Registry\nNetwork/TLS SNI | Clipboard | YARA"]
    Mon --> Bus["EventBus\n(FILE_SHARE_READ JSONL)"]
    Bus --> Heur["Heuristic Engine + Allowlist\nGOOD -> SUSPICIOUS -> DANGEROUS"]
    Bus --> Guard["Self-Protect Watchdog\nFreeze -> Dump -> Kill -> Remediate"]
    Bus --> Exp["Markdown / JSON / PCAP-Lite"]
    Exp --> Share
```

## Limitations & Threat Model

VoidBox is a **user-mode (Ring 3) triage utility**, not a kernel EDR or bare-metal hypervisor sandbox. Be aware of its engineering boundaries:

- **No kernel driver / no direct syscall hooking:** VoidBox does not install a minifilter driver or hook `ntdll`. Malware using direct syscalls (`SysWhispers`), BYOVD drivers, or kernel rootkits can bypass user-mode monitors.
- **Filesystem PID attribution:** `ReadDirectoryChangesW` does not provide originating PIDs on Windows. Always run untrusted samples inside a clean **Windows Sandbox** (`[SANDBOX]` badge) rather than a busy `[HOST]` OS; tune host/OS noise in [`rules/allowlist.json`](rules/allowlist.json).
- **Raw socket capture scope:** `SIO_RCVALL` requires elevation and captures IPv4 TCP traffic only (no IPv6 / QUIC / encrypted TLS payload decryption -- only plaintext ClientHello SNI and cleartext HTTP `Host:` headers).
- **Windows Sandbox fingerprinting:** Windows Sandbox defaults to username `WDAGUtilityAccount` and virtualized graphics. `run_in_sandbox.bat` seeds realistic decoy documents inside Sandbox to deter naive empty-desktop checks, but advanced anti-VM samples may still detect the hypervisor.
- **ETW Kernel providers:** Current telemetry uses Job Object IOCP (which catches short-lived child processes reliably) plus `wevtutil` tailing for PowerShell 4104 / Sysmon / Defender rather than a custom kernel ETW consumer.

## Quick Start

### Option 1: 1-Click Release Bundle (Zero Python Required)

1. Enable **Windows Sandbox** on Windows 10/11 Pro, Enterprise, or Education (elevated PowerShell, then reboot if prompted):
   ```powershell
   Enable-WindowsOptionalFeature -FeatureName "Containers-DisposableClientVM" -All -Online
   ```
2. Download `VoidBox-<version>-windows-x64.zip` from [Releases](https://github.com/ParityLock/VoidBox/releases) and extract it on your host.
3. Double-click **`setup_and_launch_sandbox.bat`** on your host PC. It creates `C:\SandboxShare\Samples` and `C:\SandboxShare\Reports`, writes `Sandbox_Runner.wsb`, and boots Windows Sandbox with `VoidBox.exe` mounted read-only.
4. Drop suspect files into **`C:\SandboxShare\Samples`** on your host -- they appear immediately at `Desktop\SandboxShare\Samples` inside the Sandbox.
5. Select the sample inside VoidBox (or switch to **Win+R Command**), click **Start Analysis**, and collect reports (`AI_Analysis_Report.md`, `report.json`, `events.jsonl`, `capture_lite.pcap`) from **`C:\SandboxShare\Reports`** on your host.

#### Release Archive Layout

| File / Folder | Where It Runs | Purpose |
| :--- | :--- | :--- |
| **`setup_and_launch_sandbox.bat`** | **Host PC (run this)** | Verifies Windows Sandbox, creates `C:\SandboxShare\Samples` & `Reports`, generates `Sandbox_Runner.wsb`, and launches the VM. |
| **`run_in_sandbox.bat`** | **Inside Sandbox (auto)** | Executed automatically via `.wsb` inside the VM to seed decoy files, unblock `VoidBox.exe`, and start it elevated. Do not run manually on host. |
| **`install_vt_context_menu.bat`** | **Host PC (optional)** | Adds `"Check in VirusTotal (VoidBox)"` to Explorer right-click menu (on Windows 11: hold `Shift + Right-Click`). Supports up to 15 files (with automatic retry on VT's 4 req/min public limit), live animated spinner, auto-upload of new files, and an expanding AV engine results table. |
| **`uninstall_vt_context_menu.bat`** | **Host PC (optional)** | Cleanly removes the `HKCU\Software\Classes\*\shell\VoidBoxVT` context menu key. |
| **`VoidBox.exe`** | **Inside Sandbox / `--vt-check`** | Standalone PyInstaller binary (no Python installation required). |

### Right-Click Explorer Context Menu & VirusTotal Mini-Widget (Optional)

Run **`install_vt_context_menu.bat`** (or open **`Settings -> Explorer Context Menu...`** inside VoidBox) to open the checkbox setup dialog for Windows Explorer file actions (folders are ignored; remove anytime via **Remove All** or **`uninstall_vt_context_menu.bat`**):

- **Check in VirusTotal (VoidBox):** Compact ring widget with synced Dark/OLED/Light themes, Drag & Drop, 10-minute local cache (soft-red `Re-scan` outline), streaming auto-upload up to 650 MB with percentage progress, `Pin` + orange taskbar `Notify`, `Flagged Only / All Engines` breakdown, `Copy SHA / Summary`, and `Send to VoidBox Samples`.
- **Send to VoidBox Samples:** Copies selected files straight into `C:\SandboxShare\Samples` for Windows Sandbox detonation.
- **Open VirusTotal (Upload Page):** Opens VirusTotal's web upload page in a clean standalone mini browser window.
- On **Windows 11**, hold **`Shift + Right-Click`** on a file (or click *Show more options*) to see installed entries. Re-running the setup dialog automatically detects outdated paths and lets you update or toggle checkboxes anytime.

### Option 2: Run from Source (Python 3.10+)

```powershell
git clone https://github.com/ParityLock/VoidBox.git
cd VoidBox
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Launch GUI
python main.py
```

### CLI Examples

```powershell
# Generate Sandbox_Runner.wsb
python main.py --generate-wsb --share-dir C:\SandboxShare

# Headless capture on a file (or harmless test script in examples/benign_tests/)
python main.py --headless --target examples\benign_tests\benign_telemetry_probe.py --timeout 30 --block-net

# Headless Win+R ClickFix analysis
python main.py --headless --winr "powershell -NoP -W Hidden -enc ..." --timeout 45 --block-net

# Compact VirusTotal / MalwareBazaar hash-check mini-window (files only, up to 5)
python main.py --vt-check C:\SandboxShare\Samples\sample.exe

# Build standalone VoidBox.exe locally
pip install pyinstaller
python build_exe.py --no-sign
```

## Release Integrity, SmartScreen & AV False Positives

- **SmartScreen & AV heuristics:** `VoidBox.exe` is an unsigned open-source PyInstaller binary invoking low-level Win32 analysis APIs (`CreateProcessW(CREATE_SUSPENDED)`, `ReadProcessMemory`, `NtSuspendProcess`). Windows SmartScreen and 1-2 minor AV engines on VirusTotal may flag it generically.
- **Reproducible CI builds & Sigstore Provenance:** Official release archives are built exclusively on GitHub-hosted runners via [`.github/workflows/release.yml`](.github/workflows/release.yml), accompanied by `SHA256SUMS.txt` and GitHub Artifact Attestations (`actions/attest-build-provenance`).
- **Verify SHA-256 locally:**
  ```powershell
  Get-FileHash .\VoidBox-v1.3.0-windows-x64.zip -Algorithm SHA256
  ```
- **Verify Sigstore attestation (GitHub CLI):**
  ```powershell
  gh attestation verify .\VoidBox-v1.3.0-windows-x64.zip --repo ParityLock/VoidBox
  ```

## Running Tests

```powershell
python -m unittest discover -s tests -v
```

A benign verification script is also included in [`examples/benign_tests/benign_telemetry_probe.py`](examples/benign_tests/benign_telemetry_probe.py), and a sample exported report is in [`examples/sample_ai_report.md`](examples/sample_ai_report.md).

## Security Disclaimer

VoidBox is built strictly for **defensive security research, malware triage, and educational use**. Never detonate untrusted binaries directly on a production host OS. Review [SECURITY.md](SECURITY.md) before analyzing live samples.

## Roadmap

- [x] **MITRE ATT&CK Mapping, External JSON/YAML Rules & Defanged IOCs** *(v1.1.0)*
- [x] **YARA Rule Scanning & Driverless PCAP-Lite / TLS SNI Capture** *(v1.2.0)*
- [x] **Multi-Theme UI (`Dark Legacy` / `Full Dark OLED` / `Light`)** *(v1.2.1)*
- [x] **Clipboard Hijack Detector, External `allowlist.json`, Sandbox Decoys, Right-Click VirusTotal Checker & Sigstore Provenance** *(v1.3.0)*
- [ ] **Dropped Files Quarantine & Cleaner GUI Tab for YARA / Network Hits** *(v1.4)*
- [ ] **Interactive Behavior Map** -- visual mind-map of everything the sample spawned, created, edited, and contacted (Any.Run-style) *(v1.5)*

## License

Released under the [MIT License](LICENSE).
