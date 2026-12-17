# Changelog

All notable changes to VoidBox are documented in this file.

## [1.6.0] - 2026-12-17

### Added & Improved
- **Non-Blocking Self-Updater (`Update Now` -> Status-Bar Progress -> `Restart to vX.Y.Z`) & Rich Text Release Notes (`voidbox/core/update_checker.py`, `voidbox/gui/main_window.py`)**: Added an `Update Now` flow with themed Rich Text Markdown rendering (`QTextBrowser` supporting headings, nested bold + inline code badges, and lists across `Dark Legacy`, `Full Dark OLED`, and `Light` themes). Downloads run cleanly in the background with a compact bottom status-bar progress pill and a Chrome/VS Code-style `Restart to Update` button. Verifies HTTPS GitHub hosts, `SHA256SUMS.txt` checksums, and Zip-Slip safety, preserves `Samples/`, `Reports/`, and `Sandbox_Runner.wsb`, and uses clean `git pull --ff-only` for git checkouts (never downloading `.exe` over source repos).
- **Drag & Drop Sample Loading & Instant SHA-256 Preview (`voidbox/gui/main_window.py`)**: Drop any executable or script directly onto the VoidBox window to load it into `Target & Launch`, with instant pre-launch SHA-256 hash display and one-click `Copy SHA-256`.
- **Organized `Settings -> Themes -> Winter` Submenu, Calm Background Snow & Animated Disabled-Button Frostbite (`voidbox/gui/main_window.py`, `voidbox/gui/snow_overlay.py`)**: Grouped all seasonal options under `Settings -> Themes -> Winter`, switched default snowfall to calm background snow (with opt-in `Accumulate on UI`), tightened `Target & Launch` input row spacing, and added unique randomized crystalline diagonal corner frostbite across disabled buttons (already frozen on startup, with smooth fade-in/out on state transitions and enhanced freezing on `Start Analysis` while running).

### Fixed (Full Codebase Bug Audit since v1.0.0)
- **Non-Admin Network Monitoring Fallback (`voidbox/monitors/network_monitor.py`)**: Fixed per-PID `psutil.Process(pid).net_connections()` fallback where missing `.pid` attributes caused 100% of non-admin fallback connections to be silently dropped.
- **Live Process CPU% & Dormancy-Wakeup Detection (`voidbox/monitors/process_monitor.py`)**: Cached `psutil.Process` instances per tracked PID so `cpu_percent(interval=None)` reports real CPU usage instead of staying stuck at `0.0%`.
- **Stability, Security & Edge-Case Hardening**: Added `chcp 65001` UTF-8 support for Cyrillic paths in the self-updater helper, guarded truncated PE32+ binaries against `struct.error` (`pe_inspector.py`), enforced `is_safe_to_control(pid)` in Kill-Switch tamper freeze and fixed handle/lifecycle races (`controller.py`, `win32_native.py`), added retry logic for momentarily locked clipboards (`clipboard_monitor.py`), fixed `.venv` Python resolution in `.wsb` generation and Explorer Context Menu (`wsb_generator.py`, `context_menu_setup.py`), switched `ui_settings.json` / `vt_cache.json` to atomic lock-guarded writes (`vt_widget.py`), stopped VT ring timer leak on close, prevented deleted-dialog-button crashes and stuck RMB Black Hole in `snow_overlay.py`, added thread-safe `_safe_emit` guards on window close (`main_window.py`), capped clipboard graph nodes at 10 (`behavior_graph.py`), and made `FakeNetSimulator` request threads daemonic.

## [1.5.5] - 2026-12-04

### Added & Improved (Winter Season Update)
- **Interactive Winter Snowfall (`voidbox/gui/snow_overlay.py`, `Settings -> Themes`)**: Click-through physics snowfall overlay automatically enabled during winter season (Nov 15 - Mar 15) with calm slow default snow, subtle diagonal corner frostbite on `Start Analysis` (dimming cleanly when disabled), localized snow mounds on active UI ledges, full-mound avalanche collapses, subtle toggleable `Mouse Wind`, optional `Faster Snow`, `Accumulate on All Controls`, and opt-in `RMB Black Hole` (off by default, with hidden `Ascend Black Hole` supernova mode and one-time speech-bubble hints).
- **One-Time First-Run Quick Settings Dialog**: Prompts new users once on first launch to choose their Theme (`Dark Legacy` / `Full Dark OLED` / `Light`), Winter Snowfall, Mouse Wind, RMB Black Hole, Simple vs. Pro tabs, Unlimited Timeout, and Update checks.
- **Native Windows 10/11 Dark & OLED Titlebar (`voidbox/gui/theme.py`)**: Uses `dwmapi.dll` (`DWMWA_USE_IMMERSIVE_DARK_MODE` + `DWMWA_CAPTION_COLOR`) so the window caption bar seamlessly matches `Full Dark (OLED)` (`#000000`), `Dark (Legacy)`, and `Light` themes across both the main analyzer and VirusTotal Mini-Widget.
- **Maximized Launch, Delayed Subtle Splitter Handles & VT Sandbox Warning**: Launches maximized by default, reveals subtle splitter resize handles only after resting the cursor near them (~260ms), and adds a security reminder in VirusTotal Settings to keep API keys on the host PC rather than inside Windows Sandbox.
- **Fast Win32 Toolhelp32 Process Sweep (`voidbox/monitors/process_monitor.py`)**: Replaced full-system `psutil.process_iter` attribute polling with native `CreateToolhelp32Snapshot` (~12ms vs ~3.5s) and lazy per-target queries so IOCP child-process notifications are never stalled.

## [1.5.4] - 2026-12-04

### Fixed (Critical Stability & Sandbox Hardening Hotfix)
- **Windows Sandbox BSOD (`0x80370106`) on PID Reuse (`voidbox/monitors/process_monitor.py`, `voidbox/core/controller.py`)**: Fixed a critical PID-reuse bug where a malware child reusing an exited boot-time PID (e.g. `smss.exe` PID `912`) caused BFS process sweeping to adopt `csrss.exe` / `wininit.exe` / `services.exe` / `lsass.exe` / `vmcomputeagent.exe` and terminate them on session timeout. Added strict `create_time` validation (`child.create_time >= parent.create_time` and `>= session_start_epoch`), fail-closed handling on unreadable `create_time`, and a protected `CRITICAL_OS_PROCESSES` guard across process adoption, freezing, and termination.
- **Hypervisor-Enforced Read-Only `Samples` Mount (`voidbox/core/wsb_generator.py`, `setup_and_launch_sandbox.bat`, `voidbox/gui/widgets.py`)**: Split `SandboxShare` into two dedicated `.wsb` mounts -- `C:\SandboxShare\Samples` with `<ReadOnly>true</ReadOnly>` (preventing malware inside Windows Sandbox from modifying or encrypting host samples) and `C:\SandboxShare\Reports` with `<ReadOnly>false</ReadOnly>`.
- **Default `Unlimited` Session Timeout & `Settings -> Always Unlimited Time` (`voidbox/gui/main_window.py`)**: Changed the default GUI session timeout from `120 s` to `Unlimited` so live investigations are never cut off mid-run, with a persistent `Settings -> Always Unlimited Time` toggle (default on; disabling it remembers your last manually selected timeout).

## [1.5.3] - 2026-12-04

### Added & Improved
- **Beginner-Friendly 4-Tab Default & Pro Tab Toggles (`Settings -> Panels / Tabs`)**: Starts cleanly with 4 core tabs (**`Timeline`**, **`Behavior Map`**, **`Processes`**, **`Network`**); Pro tabs (**`Detections`**, **`Files & Reg`**, **`Memory`**, **`Diff & Sandbox`**) can be toggled individually via checkboxes (or in one click via `Show All Pro Tabs`) and persist across restarts.
- **Wireshark-Style Unified `Network` Tab**: Replaced split tables with a single full-height live traffic stream (`Time | Proto | PID / Process | Source | Destination | Domain / SNI / Host | State / Info | Status`) merging TCP/UDP connections (auto-enriched with TLS SNI and DNS hostnames), TLS/HTTP captures, DNS queries, and FakeNet intercepts with protocol color coding, protocol/substring filtering, and one-click `Block IP` / `Unblock IP` / `Open PCAP`.
- **Compact Top Control Deck & Verdict Evidence Breakdown**: Compressed `Target & Launch`, `Active Protection`, `Quick Actions`, and `Verdict Banner` so telemetry tabs receive ~75% of window height; added a live evidence summary (`N heuristic(s) | M YARA | K dropped | P net`) inside the Verdict Banner and informative empty states across all tabs.

### Fixed
- **Signed Browser / Legitimate App False Positives (Microsoft Edge / Chromium)**:
  - Removed generic Win32 APIs (`NtQuerySystemInformation`, `NtSetInformationThread`) from static Anti-VM indicators and `WDAGUtilityAccount` from memory evasion strings (which naturally appears in every Sandbox process's `%USERPROFILE%`).
  - Tightened `VoidBox_Process_Injection_APIs` YARA rule and suppressed generic API-cluster YARA alerts on Authenticode-signed, unpacked targets.
  - Hardened `DANG_RANSOMWARE_BURST`, `SUSP_TEMP_EXEC_DROP`, `DANG_CREDENTIAL_LSASS_BROWSER`, and `rules/allowlist.json` so browser profile/extension caches (`scoped_dir`, `CRX_INSTALL`, `Code Cache`, `Edge/Chrome User Data`) and non-destructive `AppData` writes no longer trigger false ransomware verdicts.

## [1.5.2] - 2026-12-03

### Fixed (Hotfix Stability Update)
- **Standalone Launcher (`setup_and_launch_sandbox.bat`)**: Fixed PowerShell quoting inside `cmd.exe` that prevented `Sandbox_Runner.wsb` generation in the `v1.5.1` release bundle; verified with spaces, parentheses, `&`, and Cyrillic paths.
- **Async `Stop & Export` Button State (`voidbox/gui/main_window.py`)**: Prevented `_on_poll_tick()` from re-enabling `Start Analysis` before the background report export finishes, and moved `_stop_in_progress` / `_dump_in_progress` initialization ahead of initial button setup.
- **GitHub Release Notes (`.github/workflows/release.yml`)**: Restored concise auto-generated GitHub Release notes (full technical breakdown remains in `CHANGELOG.md`).

## [1.5.1] - 2026-12-03

### Added
- **In-App Changelog Viewer in Update Dialog (`voidbox/core/update_checker.py`, `voidbox/gui/main_window.py`, `.github/workflows/release.yml`)**: When a newer release is available, VoidBox fetches and displays all newer `CHANGELOG.md` sections directly inside a scrollable themed update dialog; GitHub Releases also extract matching `CHANGELOG.md` release notes automatically.
- **Native Real-Time Win32 Event Log Subscriptions (`voidbox/core/wevt_native.py`)**: Replaced periodic `wevtutil.exe` subprocess polling in WMI persistence (`5861`) and Evasion / PowerShell `4104` / Sysmon / Defender monitors with pure-`ctypes` `wevtapi.dll` (`EvtSubscribe` + `EvtNext` + `EvtRender`) real-time pull subscriptions (with graceful fallback).
- **RestartManager Dropped-File PID Attribution (`voidbox/core/win32_native.py`, `voidbox/monitors/file_monitor.py`)**: Queries Win32 `rstrtmgr.dll` (`RmGetList`) on newly dropped executables/scripts to attribute locking PIDs when `ReadDirectoryChangesW` lacks process info.
- **Sandbox Anti-Fingerprint Cloak (VM Only)**: Opt-in `Settings -> Protection Rules -> Sandbox Anti-Fingerprint Cloak (VM Only)` toggle (enabled by default inside Windows Sandbox only, never active on host OS) that cloaks target `USERNAME`/`COMPUTERNAME` via isolated Unicode `CreateProcessW` `lpEnvironment` and seeds realistic `WDAGUtilityAccount` profile decoys via `voidbox/core/paths.py`.

### Fixed & Hardened
- **High-DPI Windows Scaling Auto-Fit (`100%`, `125%`, `150%`)**: Fixed squished table row heights, headers, and `Behavior Map` viewport sizing on non-standard Windows DPI scales via dynamic `QFontMetrics` row/header scaling (`changeEvent` rescaling) and automatic `BehaviorMapWidget.resizeEvent` refitting.
- **64-bit Win32 `ctypes` & PyQt5 Thread Safety**: Added explicit 64-bit `.argtypes`/`.restype` and `GlobalSize`-bounded clipboard reads (`clipboard_monitor.py`, `vt_widget.py`); added `sys.excepthook` crash logging (`main.py`); made `Stop & Export` and `Dump Memory` non-blocking async GUI workers; made `VirusTotalMiniWindow` polling interruptible via `cancel_event.wait()` with token-scoped Qt signals so closing/switching files never stalls or corrupts UI state.
- **Heuristics & Attribution Accuracy (`voidbox/core/heuristics.py`, `voidbox/core/behavior_graph.py`)**:
  - Added `SUSP_FAKE_NET_C2_BEACON` (`T1071.001`, +35) so FakeNet-intercepted C2 beacons properly contribute to risk score.
  - Gated unattributed `TLS_SNI_CAPTURED`/`HTTP_HOST_CAPTURED` events against known target IPs + allowlist and grouped unattributed raw-socket captures under an honest **`OS Raw Socket (Unattributed)`** hub in Behavior Graph.
  - Fixed false-positive policy-tamper alerts on `REG_DELETE` and `DisableTaskMgr=0`, and removed the overly broad `"\\voidbox\\"` path substring check.
- **YARA, Quarantine & FakeNet Hardening**:
  - Added `FILE_SHARE_READ|WRITE|DELETE` native `CreateFileW`/`ReadFile` (`read_shared_file_bytes`) with backoff retries to prevent 0-byte / Sharing Violation races on newly dropped binaries, atomic quarantine sequence numbering, zero-RAM-duplication ZIP streaming from disk, and joining pending drop worker threads on session stop.
  - Added `uint8`/`uint16`/`uint32`/`int*` offset readers (`uint16(0) == 0x5A4D`), fail-closed handling for unsupported `pe.*`/`elf.*` module expressions, and `RLock` thread safety on `YaraEngine.reload()`.
  - Added `5.0s` socket timeout, full `POST` body draining (prevents Winsock TCP `RST`), and `EventBus` flood throttling to `FakeNetSimulator`.
- **Non-English Windows Locale, Unicode Paths, XML & HTML XSS Security**:
  - Switched `netsh` / `ipconfig` parsing to Windows OEM codepage + native `dnsapi.DnsQuery_W(DNS_QUERY_NO_WIRE_QUERY)` cache lookups + locale-safe firewall rule checks; switched `closeEvent` cleanup to session-scoped `cleanup_session_rules()`.
  - Hardened `setup_and_launch_sandbox.bat`, `install_vt_context_menu.bat`, `uninstall_vt_context_menu.bat`, and `.wsb` XML fallback generators with UTF-8 (`chcp 65001`) and strict XML escaping for Cyrillic, spaces, parentheses, and `&` characters.
  - Hardened `behavior_graph.html` embedded JSON (`\u003c`, `\u003e`, `\u0026`, `\u2028`, `\u2029`) and JS HTML/attribute escaping (`"`, `'`) against XSS from crafted filenames or registry values.
  - Fixed `allowlist.py` domain boundary matching (`microsoft.com` no longer matches `evil-microsoft.com`), prioritized user rules/YARA overrides first (`override_bundled: true` + `enabled: false`), and fixed `SelfProtectWatchdog` name matching when running under `python.exe`.

## [1.5.0] - 2026-12-03

### Added
- **Dropped Files Quarantine (`voidbox/core/quarantine.py`)**: Automatically preserves dropped executables and scripts as `<name><ext>.quarantine` (neutralized extension) alongside `manifest.json` and a pure-stdlib password-protected `quarantine_infected.zip` (password: `infected`) so stage-2 payloads survive self-deletion or Windows Sandbox teardown. Toggleable under `Settings -> Protection Rules`.
- **Dedicated `Detections` Tab**: Unified live view for **YARA Signature Matches**, **Captured TLS SNI / HTTP Host & FakeNet Intercepts**, and **Quarantined Dropped Files**, complete with **`Reload YARA`**, **`Open PCAP`**, **`VT Scan Selected`**, and **`Open Quarantine`** actions.
- **Simulated Fake Internet / INetSim-Lite (`voidbox/monitors/fake_net.py`)**: Opt-in local decoy HTTP proxy (`Settings -> Protection Rules -> Simulated Fake Internet (INetSim-Lite)`) answering malware C2 requests with plausible `200 OK` JSON responses, emitting `FAKE_NET_FOOLED` telemetry, and displaying a live **`[FAKE NET: FOOLED N]`** indicator in the Verdict Banner and `Detections` tab.
- **Scheduled Tasks & WMI Persistence Monitor (`voidbox/monitors/persistence_monitor.py`)**: Detects new/modified Task Scheduler XML definitions under `System32\Tasks` (`DANG_SCHTASKS_PERSISTENCE`, `T1053.005`) and WMI permanent event subscriptions via Event ID `5861` (`DANG_WMI_PERSISTENCE`, `T1546.003`).
- **Deep PE Static Inspector (`voidbox/core/pe_inspector.py`)**: Pure-Python `struct` parser extracting PE32/PE32+ sections, Shannon entropy, RWX self-modifying sections, packer/compiler markers (`UPX`, `MPRESS`, `VMProtect`, `Themida`, `.NET`, `PyInstaller`), and categorized suspicious API imports.
- **Session Replay (`File -> Open Previous Report...`, `Ctrl+O`)**: Load any previously exported `report.json` back into the GUI to review verdicts, timelines, processes, detections/quarantine, system diff, and the interactive `Behavior Map`.
- **In-App Rules & Allowlist Editor (`Tools -> Rules & Allowlist Editor...`, `voidbox/gui/rules_editor.py`)**: Edit user `allowlist.json`, `community_rules.json`, and `custom_yara.yar` with syntax validation and instant live reload.

## [1.4.3] - 2026-12-02

### Added
- **Static Zip-Bomb Pre-Launch Guard (`voidbox/core/zip_guard.py`)**: Inspects ZIP central-directory headers before launch (zero decompression) to warn against high-ratio compression bombs (>100:1), >2 GB unpacked declarations, >5,000 entries, or nested `.zip` bombs (`42.zip`), advising against host execution. Toggleable via `Settings -> Protection Rules -> Zip-Bomb Pre-Launch Guard` and logged as `SUSP_ZIP_BOMB` (`T1499`).
- **SandboxShare Flood Guard & Opt-in Auto-Kill (`Settings -> Protection Rules`)**: Automatically engages the Kill-Switch if a target floods `SandboxShare`, plus optional pre-configured toggles **`Auto-Kill All Target Processes on Ransomware / Flood`** and **`Auto-Kill All Target Processes on Malicious Verdict`** to freeze, dump, and terminate the entire target Job Object tree immediately.

## [1.4.2] - 2026-12-02

### Added & Improved
- **Read-Only GitHub Release Update Checker (`voidbox/core/update_checker.py`)**: Checks `releases/latest` in the background on startup (opt-out via `Settings -> Check for Updates on Startup`), notifies with an **`Open Release Page`** button (zero auto-download/auto-exec), plus manual **`Settings -> Check for Updates...`** and **`Settings -> Update Notification Sound`** toggle.
- **Cleaner Behavior Graph Attribution**: Detached unattributed `OS DNS Cache` nodes from the target root, labeled ephemeral `<15 ms` IOCP children as `PID <id> (ephemeral) | short-lived / exited before query`, and expanded host DNS exclusions in `rules/allowlist.json`.

## [1.4.1] - 2026-12-02

### Added & Improved
- **Real-Time Incremental `Behavior Map` & `Reset Zoom`**: Live-appends new nodes and edges every second during active sessions without resetting zoom/pan or moved node positions, plus a **`Reset Zoom`** button in both the GUI tab and `behavior_graph.html`.
- **Honest DNS Attribution & Allowlist Filtering in Graph**: Filters `rules/allowlist.json` domains/files out of the behavior graph and groups unattributed global Windows DNS cache entries (`pid=None`) under a dedicated **`OS DNS Cache`** node instead of falsely attaching host background DNS to target processes.
- **Post-Scan `Open Logs` Soft Highlight**: Gently highlights the `Open Logs` button after a session finishes and clears the highlight once opened or when a new run starts.
- **Toggleable VirusTotal Quick Buttons & `Settings -> Panels / Tabs`**: Added `VT API Scan` and `VT Web` buttons to Quick Actions (toggleable via `Settings -> Show VirusTotal Quick Buttons`) plus Roblox Studio-style `Settings -> Panels / Tabs` checkboxes to hide/show individual telemetry tabs.

## [1.4.0] - 2026-12-01

### Added
- **Interactive Behavior Graph (`voidbox/core/behavior_graph.py`, `behavior_graph.html`)**: Exports a self-contained, zero-CDN offline interactive HTML attack graph (`Target -> Process Tree -> Files / Registry / Network & TLS SNI / DNS / Clipboard -> YARA / Kill-Switch`) with smooth Bezier edges, pan & zoom, draggable nodes, type filters, search, Dark/OLED/Light toggle, and a click-to-inspect telemetry sidebar.
- **Native GUI `Behavior Map` Tab (`voidbox/gui/graph_view.py`)**: Interactive PyQt5 `QGraphicsView` attack map directly inside VoidBox with wheel zoom, draggable nodes, search filter, detail inspector, theme syncing, and a one-click **`Open HTML Graph`** button.

### Changed
- **Report Filename**: Renamed exported Markdown report from `AI_Analysis_Report.md` to **`Analysis_Report.md`** across the exporter, tamper-protection watchdogs, tests, and documentation.

## [1.3.2] - 2026-12-01

### Added & Improved
- **Interactive Windows Explorer Context Menu Manager (`voidbox/gui/context_menu_setup.py`, `--setup-context-menu`, `Settings -> Explorer Context Menu...`)**: Checkbox dialog to install, update, or remove right-click file actions (`Check in VirusTotal (VoidBox)`, `Send to VoidBox Samples`, `Open VirusTotal (Upload Page)`). Automatically detects stale paths on re-run so existing shortcuts can be updated in one click.
- **VirusTotal Mini-Widget Overhaul (`voidbox/gui/vt_widget.py`)**:
  - Theme selector inside `Settings` synced with VoidBox (`Dark Legacy`, `Full Dark OLED`, `Light`).
  - Smooth spinning progress ring + live timer, streaming large-file uploads (32 MB - 650 MB via `/files/upload_url`) with live percentage arc, and automatic retry on VT's 4 req/min limit (up to 15 files).
  - 10-minute local hash cache (`vt_cache.json`) with soft-red outline highlight on the **`Re-scan`** button when showing cached data.
  - **`Copy SHA`**, **`Copy Summary`**, **`Send to VoidBox Samples`**, **`Flagged Only / All Engines`** table toggle, file metadata (`size`, `type`, `First Seen`, `Last Analysis`), and **Drag & Drop** support.
  - **`Pin`** (always-on-top) and **`Notify`** (Win32 orange taskbar flash via `FlashWindowEx`) toggles with opt-in defaults in `Settings`.

## [1.3.1] - 2026-12-01

### Improved
- **VirusTotal Context-Menu Mini-Widget (`voidbox/gui/vt_widget.py`)**: Automatically uploads unknown files (<= 32 MB) via VirusTotal API v3 and polls live until completion when an API key is configured, or immediately opens VirusTotal in a mini browser window when no API key is set.
- **Context Menu Installer (`install_vt_context_menu.bat`)**: Added clear Windows 11 `Shift + Right-Click` usage instructions directly in the installer console output.
- **Cleaner Roadmap (`README.md`)**: Simplified upcoming `v1.4` and `v1.5` roadmap milestones to clear, user-facing goals.

## [1.3.0] - 2026-12-01

### Added
- **Clipboard Clipper & ClickFix Watchdog (`voidbox/monitors/clipboard_monitor.py`)**: Monitors Win32 clipboard sequence changes and attributes writes via `GetClipboardOwner` / `GetWindowThreadProcessId` to detect cryptocurrency address swaps (`DANG_CLIPBOARD_CRYPTO_HIJACK`, `T1115`, +70) and staged ClickFix commands (`SUSP_CLIPBOARD_CLICKFIX_CMD`, `T1115`, +30).
- **External Baseline Allowlist (`rules/allowlist.json` + `voidbox/core/allowlist.py`)**: Configurable OS/host noise exclusions (processes, file path fragments, extensions, DNS suffixes) merged automatically with user overrides in `%LOCALAPPDATA%\VoidBox\rules\allowlist.json`.
- **Explorer Context-Menu VirusTotal Mini-Widget (`--vt-check`, `voidbox/gui/vt_widget.py`, `install_vt_context_menu.bat`, `uninstall_vt_context_menu.bat`)**: Right-click up to 5 files (directories ignored) to compute local SHA-256 without uploading, render a compact detection ring via optional VirusTotal API v3 key, and open VirusTotal / MalwareBazaar / Hybrid Analysis in an independent mini browser window.
- **Windows Sandbox Decoy Seeding (`run_in_sandbox.bat`)**: Automatically seeds realistic decoy documents under `WDAGUtilityAccount` inside Windows Sandbox so anti-VM/stealer samples do not exit early on an empty desktop.
- **Supply Chain Build Provenance (`.github/workflows/release.yml`)**: Added `actions/attest-build-provenance@v2` (Sigstore) for release archives and `SHA256SUMS.txt`.
- **Engineering Docs & Benign Probe**: Rewrote `README.md` with explicit Win32 technical specifications, an honest **Limitations & Threat Model** section, an expanded roadmap through `v1.5`, and added `examples/benign_tests/benign_telemetry_probe.py`.

## [1.2.1] - 2026-12-01

### Added
- **Multi-Theme Support (`Settings -> Themes`)**: Added live theme switching with persistent user preference (`%LOCALAPPDATA%\VoidBox\ui_settings.json`) across **Dark (Legacy)** (default), **Full Dark (OLED `#000000`)**, and **Light** themes, including dynamic verdict banners, severity row colors, badges, and SVG control icons.

## [1.2.0] - 2026-11-30

### Added
- **YARA Rule Scanning (`voidbox/core/yara_engine.py` + `rules/yara/voidbox_builtin.yar`)**: Built-in pure-Python YARA-compatible scanner (with automatic `yara-python` acceleration when installed) supporting text (`ascii`, `wide`, `nocase`, `fullword`), hex byte patterns (`{ 4D 5A ?? 00 }`), regexes, and boolean/quantifier/filesize conditions. Automatically scans target files, dropped staging executables, and extracted process memory indicators, mapping matches to MITRE ATT&CK and `DANG_YARA_MATCH` / `SUSP_YARA_MATCH` heuristic rules.
- **Driverless PCAP-Lite & TLS SNI / HTTP Host Capture (`voidbox/monitors/tls_sni_monitor.py`)**: Uses elevated Windows `SIO_RCVALL` raw IPv4 sockets (zero Npcap/WinPcap drivers required) to extract plaintext TLS ClientHello SNI hostnames and HTTP `Host:` headers for deeper C2 inspection, streaming Wireshark-compatible `capture_lite.pcap` (`LINKTYPE_RAW`) artifacts into each session report folder.
- **Host Noise Reduction**: Filtered Python bytecode cache writes (`__pycache__`, `.pyc`, `.pyo`) and internal `capture_lite.pcap` writes in `FileMonitor` to reduce false-positive bursts when testing on host OS.
- **AI Report & Defanged IOC Integration**: Added `## 13. YARA Rule Matches`, `Captured TLS SNI / HTTP Host` + `PCAP-Lite Artifact` in `AI_Analysis_Report.md`, and automatic defanging of captured SNI C2 hostnames/IPs.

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
