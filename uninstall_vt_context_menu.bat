@echo off
chcp 65001 >nul
setlocal

reg delete "HKCU\Software\Classes\*\shell\VoidBoxVT" /f >nul 2>&1
reg delete "HKCU\Software\Classes\*\shell\VoidBoxSamples" /f >nul 2>&1
reg delete "HKCU\Software\Classes\*\shell\VoidBoxOpenVT" /f >nul 2>&1

echo [OK] Removed all VoidBox Windows Explorer context menu entries (VirusTotal, Samples, Upload Page).
pause
endlocal
