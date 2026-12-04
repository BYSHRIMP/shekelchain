@echo off
chcp 65001 >nul
setlocal
set "HERE=%~dp0"
if "%~1"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%HERE%Launch_ShekelChain_GUI.ps1"
) else if exist "%HERE%shekeld.exe" (
    "%HERE%shekeld.exe" %*
) else if exist "%HERE%..\target\release\shekeld.exe" (
    "%HERE%..\target\release\shekeld.exe" %*
) else (
    echo ERR_LAUNCHER: shekeld.exe not found.
    exit /b 1
)
