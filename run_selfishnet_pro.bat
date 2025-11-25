@echo off
cd /d "%~dp0"

REM Check for admin rights
net session >nul 2>&1
if %errorLevel% neq 0 (
    powershell -Command "Add-Type -AssemblyName PresentationFramework; [System.Windows.MessageBox]::Show('SelfishNet Pro requires Administrator privileges.`n`nPlease right-click this file and select \"Run as administrator\"', 'Administrator Rights Required', 'OK', 'Warning')"
    exit /b 1
)

REM Run Python with no console window
start "" pythonw selfishnet_pro.py
exit
