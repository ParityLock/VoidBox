[AI SECURITY ANALYST BRIEF]
Analyze the VoidBox behavioral sandbox telemetry below. Assess: (1) malicious intent and attack chain stage, (2) persistence or policy-tampering mechanisms, (3) C2 / network / DNS / memory IOCs, and (4) concrete containment and remediation steps.

# VoidBox Session Report: voidbox_20261129_215929_9972 [DANGEROUS]

## 1. Verdict & Session Summary
- **Final Verdict:** `[DANGEROUS]` (Score: `95`)
- **Verdict Reason:** Triggered DANG_PROCESS_INJECTION_CHAIN (Process Injection or Hollowing Chain), total score=95
- **Started (UTC):** `2026-11-29T21:59:29.966Z`
- **Ended (UTC):** `2026-11-29T21:59:33.400Z`
- **Duration:** `3263.8 ms` (3.26 s)
- **Environment:** `Windows Sandbox` | **Privilege:** `Standard User`
- **Run Config:** mode=`FILE`, timeout=`8s`, block_outbound=`False`, strict_lockdown=`False`, self_protect=`True`, tamper_action=`FREEZE_DUMP_KILL`

## 2. Kill-Switch & Self-Protection
- **Status:** Not triggered.

## 3. Verdict Escalation Timeline
- `+0.0 ms` `IDLE` -> `GOOD` (score `0`) [GOOD_CLEAN_EXEC]: Target started under pre-armed hooks with no suspicious behavior
- `+202.4 ms` `GOOD` -> `SUSPICIOUS` (score `35`) [SUSP_RECON_COMMAND]: Triggered SUSP_RECON_COMMAND (Host or Network Reconnaissance Command), total score=35
- `+3186.9 ms` `SUSPICIOUS` -> `DANGEROUS` (score `95`) [DANG_PROCESS_INJECTION_CHAIN]: Triggered DANG_PROCESS_INJECTION_CHAIN (Process Injection or Hollowing Chain), total score=95

## 4. Target Metadata
- **Mode:** `FILE` | **Display Name:** `demo_probe.py`
- **Path:** `C:\Users\WDAGUtilityAccount\Desktop\SandboxShare\Samples\demo_probe.py`
- **Size:** `309 bytes` | **Extension:** `.py`
- **Timestamps (UTC):** created=`2026-11-29T21:59:29Z`, modified=`2026-11-29T21:59:29Z`
- **Command Line:** `"C:\VoidBoxPython\python.exe" "C:\Users\WDAGUtilityAccount\Desktop\SandboxShare\Samples\demo_probe.py"`

## 5. Triggered Heuristic Hits
- `[GOOD]` **GOOD_CLEAN_EXEC** (Clean Execution Baseline) | `+0` pts | hits=`1` | `+0.0 ms` | evidence: `Target started under pre-armed hooks with no suspicious behavior`
- `[SUSPICIOUS]` **SUSP_SHELL_SPAWN** (Command Shell or Script Host Spawn) | `+20` pts | hits=`1` | `+202.4 ms` pid=`29376` | evidence: `cmd.exe: cmd /c whoami`
- `[SUSPICIOUS]` **SUSP_RECON_COMMAND** (Host or Network Reconnaissance Command) | `+15` pts | hits=`2` | `+202.4 ms` pid=`29376` | evidence: `cmd /c whoami`
- `[DANGEROUS]` **DANG_PROCESS_INJECTION_CHAIN** (Process Injection or Hollowing Chain) | `+60` pts | hits=`1` | `+3186.9 ms` pid=`14712` | evidence: `Memory API strings: WriteProcessMemory, IsDebuggerPresent, CryptUnprotectData, MiniDumpWriteDump, CheckRemoteDebuggerPresent, CreateRemoteThread`

## 6. Process Tree
- PID `14712` (PPID `36188`) `python.exe` [exited, active] `+165.6 ms`: `"C:\VoidBoxPython\python.exe" "C:\Users\WDAGUtilityAccount\Desktop\SandboxShare\Samples\demo_probe.py"`
- PID `14536` (PPID `14712`) `conhost.exe` [exited, active] `+4.1 ms`: `\??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1`
- PID `29376` (PPID `14712`) `cmd.exe` [exited, active] `+202.2 ms`: `cmd /c whoami`
- PID `35252` (PPID `29376`) `conhost.exe` [exited, active] `+229.0 ms`: `\??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1`
- PID `20312` (PPID `29376`) `whoami.exe` [exited, active] `+263.7 ms`: `whoami`

## 7. Network Connections & Blocked IPs
- No network connections or blocked IPs recorded.

## 8. DNS Queries
- No DNS queries captured.

## 9. Key File, Registry, ETW, Evasion & Self-Protect Events
- `+0.0 ms` [SELF_PROTECT/GOOD] `SELF_HARDEN`: Running non-admin with tamper-resistant FILE_SHARE_READ logs & Job Object watchdog
- `+296.7 ms` [FILE/INFO] `FILE_CREATED`: File created: C:\Users\WDAGUtilityAccount\Desktop\SandboxShare\Samples\stage_output.txt
- `+297.6 ms` [FILE/INFO] `FILE_MODIFIED`: File modified: C:\Users\WDAGUtilityAccount\Desktop\SandboxShare\Samples\stage_output.txt
- `+3186.9 ms` [HEURISTIC/HIGH] `DANG_PROCESS_INJECTION_CHAIN` PID `14712` (): [DANGEROUS] Process Injection or Hollowing Chain (+60): Memory API strings: WriteProcessMemory, IsDebuggerPresent, CryptUnprotectData, MiniDumpWriteDump, CheckRemoteDebuggerPresent, CreateRemoteThread
- `+3186.9 ms` [VERDICT/HIGH] `VERDICT_DANGEROUS`: [DANGEROUS] Verdict escalated SUSPICIOUS -> DANGEROUS (score 95): Triggered DANG_PROCESS_INJECTION_CHAIN (Process Injection or Hollowing Chain), total score=95

## 10. System State Diff
- **Created Files** (1):
  - `C:\Users\WDAGUtilityAccount\Desktop\SandboxShare\Samples\stage_output.txt`
- **Modified Files** (1):
  - `C:\Users\WDAGUtilityAccount\Desktop\SandboxShare\Samples\out\voidbox_20261129_215929_9972\events.jsonl`

## 11. Memory Dump IOCs
### PID `14712` (`python.exe`) @ `+801.4 ms` (29716480 bytes scanned)
- **URLs** (23):
  - `https://example-telemetry-check.invalid/stage2`
  - `https://docs.python.org/3/howto/mro.html`
  - `https://aka.ms/wslinstall`
  - `https://aka.ms/hcsadmin`
  - `https://en.wikipedia.org/wiki/Cache_replacement_policies#Least_recently_used_(LRU`
  - `https://github.com/pypa/setuptools/issues/417#issuecomment-392298401`
  - `https://github.com/pypa/setuptools/issues/new?template=distutils-deprecation.yml`
  - `https://www.python.org/psf/license/`
  - `https://peps.python.org/pep-0263/`
  - `http://schemas.microsoft.com/SMI/2016/WindowsSettings`
  - `https://go.microsoft.com/fwlink/?linkid=852747`
  - `https://go.microsoft.com/fwlink/?linkid=851152`
  - `http://go.microsoft.com/fwlink/?LinkId=228610`
  - `http://go.microsoft.com/fwlink/?LinkId=168895`
  - `https://go.microsoft.com/fwlink/?linkid=850659`
  - `http://schemas.microsoft.com/SMI/2024/WindowsSettings`
  - `http://schemas.microsoft.com/SMI/2005/WindowsSettings`
  - `http://schemas.microsoft.com/SMI/2019/WindowsSettings`
  - `http://schemas.microsoft.com/SMI/2013/WindowsSettings`
  - `http://schemas.microsoft.com/SMI/2020/WindowsSettings`
  - `http://schemas.microsoft.com/SMI/2014/WindowsSettings`
  - `http://schemas.microsoft.com/SMI/2011/WindowsSettings`
  - `http://schemas.microsoft.com/SMI/2017/WindowsSettings`
- **IPs** (18):
  - `192.0.2.1`
  - `2.5.5.1`
  - `2.5.5.7`
  - `2.5.5.14`
  - `192.0.2.0`
  - `192.0.2.2`
  - `192.0.2.4`
  - `192.0.2.8`
  - `192.0.2.130`
  - `192.0.2.128`
  - `192.0.2.64`
  - `192.0.2.192`
  - `192.0.2.32`
  - `192.0.0.9`
  - `192.0.0.10`
  - `192.0.0.170`
  - `198.51.100.0`
  - `203.0.113.0`
- **Commands** (33):
  - `C:\WINDOWS\SYSTEM32\cmd.exe`
  - `\??\C:\WINDOWS\SYSTEM32\cmd.exe`
  - `netbios.dllext-ms-win-net-netbios-l1-1-0netshell.dllext-ms-win-net-netshell-l1-1-0ndfapi.dllext-ms-win-net-nfdapi-l1-1-1ext-ms-win-net-vpn-l1-1-0netio.sysext-ms-win-netio-l1-1-0netprovfw.dllext-ms-win-netprovision-net...`
  - `ComSpec=C:\WINDOWS\system32\cmd.exe`
  - `PSModulePath=WindowsPowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\WINDOWS\system32\WindowsPowerShell\v1.0\Modules`
  - `C:\WINDOWS\System32\WindowsPowerShell\v1.0\`
  - `ppData\Local\Temp\voidbox_demo_vqjqlzen\cmd.exe`
  - `OWS;C:\WINDOWS\System32\Wbem;C:\WINDOWS\System32\WindowsPowerShell\v1.0\;C:\WINDOWS\System32\OpenSSH\;C:\Program Files\dotnet\;C:\Program Files\NVIDIA Corpo`
  - `WindowsPowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\WINDOWS\system32\WindowsPowerShell\v1.0\Modules`
  - `C:\WINDOWS\system32\cmd.exe`
  - `tion Wizard or the Test-Cluster Windows PowerShell cmdlet.`
  - `of fix quorum mode retry the Update-ClusterFunctionalLevel PowerShell cmdlet to update the cluster functional level.`
  - `using the Stop-Cluster PowerShell cmdlet followed by the Start-Cluster PowerShell cmdlet and all cluster features will`
  - `Drive encryption cannot occur while boot debugging is enabled. Use the bcdedit command-line tool to turn off boot debugging.`
  - `An error occurred when running a PowerShell script.`
  - `An error occurred when interacting with PowerShell runtime.`
  - `PowerShell\v1.0\;C:\WINDOWS\System32\OpenSSH\;C:\Program Files\dotnet\;C:\Program Files\NVIDIA Corporation\NVIDIA App\NvDLISR;C:\Program Files (x86)\NVIDIA Corporation\PhysX\Common;C:\Program File`
  - `PSModulePath=WindowsPowerShell\Modules;C:\Progr`
  - `iles\WindowsPowerShell\Modules;C:\WINDOWS\system32\WindowsPowerShell\v1.0\Modules`
  - `cmd.exe`
  - ... (13 more omitted)
- **Registry Paths** (19):
  - `LoadKey() - Creates a subkey under HKEY_USER or HKEY_LOCAL_MACHINE and`
  - `HKEY_CLASSES_ROOT`
  - `HKEY_USERS`
  - `HKEY_PERFORMANCE_DATA`
  - `HKEY_CURRENT_CONFIG`
  - `HKEY_DYN_DATA`
  - `HKEY_CURRENT_USER`
  - `HKEY_LOCAL_MACHINE`
  - `An already open key, or any one of the predefined HKEY_* constants.`
  - `The MSDN docs imply key must be in the HKEY_USER or HKEY_LOCAL_MACHINE`
  - `An already open key, or one of the predefined HKEY_* constants.`
  - `HKEY_CURRENT_USERrW`
  - `HKEY_LOCAL_MACHINEr`
  - `RegKrnGetHKEY_ClassesRootAddress`
  - `%HKEY_CURRENT_USER`
  - `%HKEY_LOCAL_MACHINE`
  - `%HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRoot%`
  - `%HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\ProgramFilesDir%`
  - `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\WinSock2\Parameters`
- **File Paths** (60):
  - `C:\Users\WDAGUtilityAccount\AppData\Lo`
  - `C:\VoidBoxPython\`
  - `C:\VoidBoxPython\python.exe`
  - `LOCALAPPDATA=C:\Users\WDAGUtilityAccount\AppData\Local`
  - `_LOCALAPPDATA=C:\Users\WDAGUtilityAccount\AppData\Local`
  - `"C:\VoidBoxPython\python.exe" "C:\Users\WDAGUtilityAccount\Desktop\SandboxShare\Samples\demo_probe.py"`
  - `APPDATA=C:\Users\WDAGUtilityAccount\AppData\Roaming`
  - `OneDriveConsumer=C:\Users\WDAGUtilityAccount\OneDrive`
  - `OneDrive=C:\Users\WDAGUtilityAccount\OneDrive`
  - `TEMP=C:\Users\WDAGUtilityAccount\AppData`
  - `PATH=C:\VoidBoxPython\Lib\site-packages\PyQt5\Qt5\bin`
  - `PUBLIC=C:\Users\Public`
  - `TMP=C:\Users\WDAGUtilityAccount\AppData\Local\Temp`
  - `_TEMP=C:\Users\WDAGUtilityAccount\AppData\Local\Temp`
  - `_TMP=C:\Users\WDAGUtilityAccount\AppData\Local\Temp`
  - `USERPROFILE=C:\Users\WDAGUtilityAccount`
  - `TEMP=C:\Users\WDAGUtilityAccount\AppData\Local\Temp`
  - `C:\VoidBoxPython\Lib\site-packages\PyQt5\Qt5\bin`
  - ... (40 more omitted)
- **Suspicious APIs** (9):
  - `WriteProcessMemory`
  - `IsDebuggerPresent`
  - `CryptUnprotectData`
  - `MiniDumpWriteDump`
  - `CheckRemoteDebuggerPresent`
  - `CreateRemoteThread`
  - `VirtualAllocEx`
  - `NtUnmapViewOfSection`
  - `NtSuspendProcess`
### PID `14536` (`conhost.exe`) @ `+801.4 ms` (0 bytes scanned)
- **Scan Note:** `[WinError 87] The parameter is incorrect.`
