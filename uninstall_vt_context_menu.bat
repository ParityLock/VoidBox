@echo off
setlocal
set "REG_KEY=HKCU\Software\Classes\*\shell\VoidBoxVT"

reg delete "%REG_KEY%" /f >nul 2>&1
if %errorlevel%==0 (
    echo [OK] Removed "Check in VirusTotal (VoidBox)" from Windows file context menu.
) else (
    echo [INFO] Context menu entry was already removed or not installed.
)
pause
endlocal
