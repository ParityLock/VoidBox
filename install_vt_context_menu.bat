@echo off
chcp 65001 >nul
setlocal
set "ROOT=%~dp0"

echo [VoidBox] Opening Explorer Context Menu Setup...
echo           (Windows 11 tip: hold SHIFT + Right-Click on any file to see installed options)

if exist "%ROOT%VoidBox.exe" (
    start "" "%ROOT%VoidBox.exe" --setup-context-menu
    exit /b 0
)

if exist "%ROOT%main.py" (
    set "PYW=pythonw.exe"
    for /f "delims=" %%P in ('where pythonw.exe 2^>nul') do (
        set "PYW=%%P"
        goto :found_py
    )
:found_py
    start "" "%PYW%" "%ROOT%main.py" --setup-context-menu
    exit /b 0
)

echo [ERROR] Could not find VoidBox.exe or main.py next to this script.
pause
exit /b 1
endlocal
