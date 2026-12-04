@echo off
chcp 65001 >nul
setlocal
set "HERE=%~dp0"
echo ====================================================================
echo   ShekelChain v2.2.0 -- Join Network (Seed URL / Relay / Invite)
echo ====================================================================
echo.
set /p "SEEDURL=Public Seed Manifest URL (or press Enter to use seeds.txt): "
set /p "INVITE=Paste SHEKEL-INVITE/... code (or press Enter to skip): "
set /p "RELAY=Enter CGNAT Relay HOST:PORT (or press Enter to skip): "
set /p "NET=Network ID if not using invite (Enter for shekel-mainnet): "
if "%NET%"=="" set "NET=shekel-mainnet"
set /p "PORT=Local P2P port (Enter for 6131): "
if "%PORT%"=="" set "PORT=6131"
set /p "WEBPORT=Local Web UI port (Enter for 8131): "
if "%WEBPORT%"=="" set "WEBPORT=8131"
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%HERE%Launch_ShekelChain_GUI.ps1" -Port %PORT% -WebPort %WEBPORT% -Network "%NET%" -Invite "%INVITE%" -Relay "%RELAY%" -SeedUrl "%SEEDURL%"
pause
