@echo off
setlocal
set "ROOT=%~dp0"
set "REG_KEY=HKCU\Software\Classes\*\shell\VoidBoxVT"

if exist "%ROOT%VoidBox.exe" (
    reg add "%REG_KEY%" /ve /t REG_SZ /d "Check in VirusTotal (VoidBox)" /f >nul
    reg add "%REG_KEY%" /v "Icon" /t REG_SZ /d "%ROOT%VoidBox.exe,0" /f >nul
    reg add "%REG_KEY%" /v "MultiSelectModel" /t REG_SZ /d "Player" /f >nul
    reg add "%REG_KEY%\command" /ve /t REG_SZ /d "\"%ROOT%VoidBox.exe\" --vt-check \"%%1\"" /f >nul
    goto :done
)

if exist "%ROOT%main.py" (
    set "PYW=pythonw.exe"
    for /f "delims=" %%P in ('where pythonw.exe 2^>nul') do (
        set "PYW=%%P"
        goto :found_py
    )
:found_py
    reg add "%REG_KEY%" /ve /t REG_SZ /d "Check in VirusTotal (VoidBox)" /f >nul
    reg add "%REG_KEY%" /v "Icon" /t REG_SZ /d "%ROOT%assets\voidbox.ico" /f >nul
    reg add "%REG_KEY%" /v "MultiSelectModel" /t REG_SZ /d "Player" /f >nul
    reg add "%REG_KEY%\command" /ve /t REG_SZ /d "\"%PYW%\" \"%ROOT%main.py\" --vt-check \"%%1\"" /f >nul
    goto :done
)

echo [ERROR] Could not find VoidBox.exe or main.py next to this script.
pause
exit /b 1

:done
echo.
echo [OK] Added "Check in VirusTotal (VoidBox)" to Windows file context menu (files only, up to 15 at once; VT free API allows 4 req/min with auto-retry).
echo.
echo HOW TO USE:
echo   - On Windows 11: hold SHIFT + Right-Click on any file (or click "Show more options")
echo     and choose "Check in VirusTotal (VoidBox)".
echo   - On Windows 10: simply Right-Click on any file.
echo   - Tip: click "API Key" inside the mini-window once to enable automatic file upload
echo     and live detection ring scores directly inside the widget.
echo.
echo Run uninstall_vt_context_menu.bat anytime to remove it cleanly.
pause
endlocal
