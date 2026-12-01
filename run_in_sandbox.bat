@echo off
setlocal
set PYTHONDONTWRITEBYTECODE=1
set "VOIDBOX_DIR=%~dp0"
set "PY_MOUNT=C:\VoidBoxPython"

reg add "HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy" /v VerifiedAndReputablePolicyState /t REG_DWORD /d 0 /f >nul 2>&1
"%SystemRoot%\System32\CiTool.exe" -r >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction SilentlyContinue } catch {}"

rem Seed realistic decoy files only inside Windows Sandbox (WDAGUtilityAccount) so Anti-VM/stealer samples do not exit early on an empty desktop
if /I "%USERNAME%"=="WDAGUtilityAccount" (
    if not exist "%USERPROFILE%\Documents\Q4_Invoice_Summary.txt" (
        echo Invoice #4812 - Paid 2026-10-14 > "%USERPROFILE%\Documents\Q4_Invoice_Summary.txt"
        echo Quarterly Budget Notes > "%USERPROFILE%\Documents\Budget_2026.txt"
        echo Meeting notes and action items > "%USERPROFILE%\Desktop\Work_Notes.txt"
        echo Seed phrase reminder: check hardware key > "%USERPROFILE%\Documents\Wallet_Notes.txt"
    )
)

if exist "%VOIDBOX_DIR%main.py" (
    if exist "%PY_MOUNT%\pythonw.exe" (
        set "PYTHONHOME=%PY_MOUNT%"
        set "PATH=%PY_MOUNT%;%PY_MOUNT%\Scripts;%PY_MOUNT%\Lib\site-packages\PyQt5\Qt5\bin;%PATH%"
        set "QT_QPA_PLATFORM_PLUGIN_PATH=%PY_MOUNT%\Lib\site-packages\PyQt5\Qt5\plugins\platforms"
        start "" "%PY_MOUNT%\pythonw.exe" "%VOIDBOX_DIR%main.py"
        exit /b 0
    )
    if exist "%PY_MOUNT%\python.exe" (
        set "PYTHONHOME=%PY_MOUNT%"
        set "PATH=%PY_MOUNT%;%PY_MOUNT%\Scripts;%PY_MOUNT%\Lib\site-packages\PyQt5\Qt5\bin;%PATH%"
        set "QT_QPA_PLATFORM_PLUGIN_PATH=%PY_MOUNT%\Lib\site-packages\PyQt5\Qt5\plugins\platforms"
        start "" "%PY_MOUNT%\python.exe" "%VOIDBOX_DIR%main.py"
        exit /b 0
    )
)

if exist "%VOIDBOX_DIR%VoidBox.exe" (
    if exist "%VOIDBOX_DIR%VoidBox.cer" (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Import-Certificate -FilePath '%VOIDBOX_DIR%VoidBox.cer' -CertStoreLocation Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Out-Null } catch {}"
    )
    if not exist "C:\Temp" mkdir "C:\Temp"
    copy /Y "%VOIDBOX_DIR%VoidBox.exe" "C:\Temp\VoidBox.exe" >nul
    powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Unblock-File -Path 'C:\Temp\VoidBox.exe' -ErrorAction SilentlyContinue } catch {}"
    start "" "C:\Temp\VoidBox.exe"
    exit /b 0
)

python "%VOIDBOX_DIR%main.py"
endlocal
