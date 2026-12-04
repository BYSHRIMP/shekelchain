param(
    [int]$Port = 6130,
    [int]$WebPort = 8130,
    [string]$Wallet = ".\shekel_wallet.key",
    [string]$Password = "",
    [string]$Network = "shekel-mainnet",
    [string]$Invite = "",
    [string]$Relay = "",
    [string]$SeedUrl = ""
)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

$exe = Join-Path $here "shekeld.exe"
if (-not (Test-Path $exe)) {
    $exe = Join-Path (Split-Path -Parent $here) "target\release\shekeld.exe"
}
if (-not (Test-Path $exe)) {
    Write-Host "ERR_LAUNCHER: shekeld.exe not found." -ForegroundColor Red
    exit 1
}

$logOut = Join-Path $here "shekel_node.log"
$logErr = Join-Path $here "shekel_node.err.log"
Remove-Item -Force $logOut, $logErr -ErrorAction SilentlyContinue

$argList = @(
    "node",
    "--bind", "0.0.0.0",
    "--port", "$Port",
    "--web-port", "$WebPort",
    "--web-dir", ".\gui",
    "--wallet", $Wallet,
    "--network", $Network,
    "--minyan-size", "2",
    "--shabbat-mode", "fast",
    "--upnp",
    "--stun"
)
if ($Password -ne "") {
    $argList += @("--password", $Password)
}
if ($Invite -ne "") {
    $argList += @("--invite", $Invite)
}
if ($Relay -ne "") {
    $argList += @("--relay", $Relay)
}
if ($SeedUrl -ne "") {
    $argList += @("--seed-url", $SeedUrl)
}

Write-Host "Starting ShekelChain node on port $Port (Web UI: http://127.0.0.1:$WebPort)..."
$proc = Start-Process -FilePath $exe -ArgumentList $argList -RedirectStandardOutput $logOut -RedirectStandardError $logErr -PassThru -NoNewWindow

$url = ""
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 250
    if (Test-Path $logOut) {
        $txt = Get-Content $logOut -Raw -ErrorAction SilentlyContinue
        if ($txt -match "(http://127\.0\.0\.1:\d+/\?token=[0-9a-fA-F]+)") {
            $url = $Matches[1]
            break
        }
    }
    if ($proc.HasExited) { break }
}

if ($proc.HasExited) {
    Write-Host "Node exited unexpectedly. Output log:" -ForegroundColor Red
    if (Test-Path $logOut) { Get-Content $logOut }
    if (Test-Path $logErr) { Get-Content $logErr }
    exit 1
}

if ($url -ne "") {
    Write-Host "Opening Web Treasury Console: $url" -ForegroundColor Green
    Start-Process $url
} else {
    Write-Host "Node started (PID $($proc.Id)). Check $logOut for dashboard URL."
}

Write-Host "Node is running. Press Ctrl+C or close this window to stop."
$proc.WaitForExit()
