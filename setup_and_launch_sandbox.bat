@echo off
chcp 65001 >nul
setlocal
set "ROOT=%~dp0"
set "ROOT_NO_SLASH=%ROOT%"
if "%ROOT_NO_SLASH:~-1%"=="\" set "ROOT_NO_SLASH=%ROOT_NO_SLASH:~0,-1%"
set "SHARE_DIR=C:\SandboxShare"

if not exist "%SystemRoot%\System32\WindowsSandbox.exe" (
    echo [ERROR] WindowsSandbox.exe was not found on this machine.
    echo.
    echo Windows Sandbox requires Windows 10/11 Pro, Enterprise, or Education with Virtualization enabled.
    echo To enable it, open an elevated PowerShell and run:
    echo   Enable-WindowsOptionalFeature -FeatureName "Containers-DisposableClientVM" -All -Online
    echo Or enable "Windows Sandbox" under "Turn Windows features on or off", then reboot.
    pause
    exit /b 1
)

if not exist "%SHARE_DIR%\Samples" mkdir "%SHARE_DIR%\Samples"
if not exist "%SHARE_DIR%\Reports" mkdir "%SHARE_DIR%\Reports"

rem Case 1: Release bundle (VoidBox.exe sits directly next to this .bat - zero Python needed on host)
if exist "%ROOT%VoidBox.exe" (
    echo [VoidBox] Standalone Release detected. Generating Sandbox_Runner.wsb...
    powershell -NoProfile -ExecutionPolicy Bypass -Command ^
      "$share = [System.Security.SecurityElement]::Escape($env:SHARE_DIR); $root = [System.Security.SecurityElement]::Escape($env:ROOT_NO_SLASH); $out = Join-Path $env:ROOT 'Sandbox_Runner.wsb'; $xml = \"<Configuration>`r`n  <VGpu>Disable</VGpu>`r`n  <Networking>Enable</Networking>`r`n  <ClipboardRedirection>Enable</ClipboardRedirection>`r`n  <AudioInput>Disable</AudioInput>`r`n  <ProtectedClient>Enable</ProtectedClient>`r`n  <MappedFolders>`r`n    <MappedFolder>`r`n      <HostFolder>$share</HostFolder>`r`n      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\SandboxShare</SandboxFolder>`r`n      <ReadOnly>false</ReadOnly>`r`n    </MappedFolder>`r`n    <MappedFolder>`r`n      <HostFolder>$root</HostFolder>`r`n      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\VoidBox</SandboxFolder>`r`n      <ReadOnly>true</ReadOnly>`r`n    </MappedFolder>`r`n  </MappedFolders>`r`n  <LogonCommand>`r`n    <Command>C:\Users\WDAGUtilityAccount\Desktop\VoidBox\run_in_sandbox.bat</Command>`r`n  </LogonCommand>`r`n</Configuration>`r`n\"; [System.IO.File]::WriteAllText($out, $xml, (New-Object System.Text.UTF8Encoding($false)))"
    if errorlevel 1 (
        echo [ERROR] Failed to generate Sandbox_Runner.wsb.
        pause
        exit /b 1
    )
    goto :launch
)

rem Case 2: Source repo with built dist\VoidBox.exe -> use standalone mode
if exist "%ROOT%dist\VoidBox.exe" (
    copy /Y "%ROOT%run_in_sandbox.bat" "%ROOT%dist\run_in_sandbox.bat" >nul
    echo [VoidBox] Built dist\VoidBox.exe detected. Generating standalone Sandbox_Runner.wsb...
    python "%ROOT%main.py" --generate-wsb --standalone-exe-mode --share-dir "%SHARE_DIR%" --wsb-output "%ROOT%Sandbox_Runner.wsb"
    if errorlevel 1 (
        echo [ERROR] Failed to generate Sandbox_Runner.wsb.
        pause
        exit /b 1
    )
    goto :launch
)

rem Case 3: Source repo without built exe -> dev-python mode
echo [VoidBox] Source mode detected. Generating dev-python Sandbox_Runner.wsb...
python "%ROOT%main.py" --generate-wsb --dev-python-mode --share-dir "%SHARE_DIR%" --wsb-output "%ROOT%Sandbox_Runner.wsb"
if errorlevel 1 (
    echo [ERROR] Failed to generate Sandbox_Runner.wsb. Make sure Python is on PATH.
    pause
    exit /b 1
)

:launch
echo [VoidBox] Launching Windows Sandbox...
start "" "%ROOT%Sandbox_Runner.wsb"
endlocal
