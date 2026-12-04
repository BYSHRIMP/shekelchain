@echo off
chcp 65001 >nul
setlocal
set "HERE=%~dp0"
if exist "%HERE%shekeld.exe" (
    "%HERE%shekeld.exe" menu %*
) else if exist "%HERE%target\release\shekeld.exe" (
    "%HERE%target\release\shekeld.exe" menu %*
) else (
    echo ERR_LAUNCHER: shekeld.exe not found next to ShekelChain.bat or under target\release\.
    exit /b 1
)
