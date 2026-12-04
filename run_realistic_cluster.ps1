param(
    [string]$DataRoot = ".\sim_cluster",
    [int]$BasePort = 6130,
    [int]$WebPort = 8130,
    [int]$RelayPort = 6145,
    [int]$Difficulty = 5,
    [switch]$OpenBrowser
)

$ErrorActionPreference = "Continue"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

$exe = ".\dist\shekeld.exe"
if (-not (Test-Path $exe)) {
    $exe = ".\target\release\shekeld.exe"
}
if (-not (Test-Path $exe)) {
    Write-Host "ERR: shekeld.exe not found in .\dist\ or .\target\release\." -ForegroundColor Red
    exit 1
}

$webDir = if (Test-Path ".\dist\gui\index.html") { ".\dist\gui" } elseif (Test-Path ".\gui\index.html") { ".\gui" } else { "" }

Remove-Item -Recurse -Force $DataRoot -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $DataRoot | Out-Null

$procs = @()
$nodeProcs = @()

try {
    # 1. CGNAT TCP Relay
    $pRelay = Start-Process $exe -ArgumentList "relay --bind 127.0.0.1 --port $RelayPort" `
        -RedirectStandardOutput "$DataRoot\relay.log" -RedirectStandardError "$DataRoot\relay.err.log" `
        -PassThru -NoNewWindow
    $procs += $pRelay
    Start-Sleep -Milliseconds 500

    # 2. Node 0: encrypted miner wallet + Web GUI + UPnP + STUN + Relay
    $minerWf = "$DataRoot\miner_0.key"
    $mOut = (& $exe wallet init --file $minerWf --password "miner_pass_0") -join "`n"
    $null = $mOut -match "ADDRESS:\s+(SHK1\S+)"
    $minerAddr = $Matches[1]

    $n0Args = "node --bind 127.0.0.1 --port $BasePort --web-port $WebPort --network real_sim --minyan-size 10 --shabbat-mode fast --difficulty $Difficulty --data-dir `"$DataRoot\n0`" --wallet `"$minerWf`" --password miner_pass_0 --relay 127.0.0.1:$RelayPort --upnp --stun"
    if ($webDir -ne "") { $n0Args += " --web-dir `"$webDir`"" }
    $p0 = Start-Process $exe -ArgumentList $n0Args `
        -RedirectStandardOutput "$DataRoot\n0.log" -RedirectStandardError "$DataRoot\n0.err.log" `
        -PassThru -NoNewWindow
    $procs += $p0
    $nodeProcs += $p0
    Start-Sleep -Milliseconds 600

    # 3. Nodes 1..8: direct P2P validators
    for ($i = 1; $i -le 8; $i++) {
        $p = $BasePort + $i
        $wf = "$DataRoot\miner_$i.key"
        $null = (& $exe wallet init --file $wf)
        $pr = Start-Process $exe -ArgumentList "node --bind 127.0.0.1 --port $p --web-port 0 --peer 127.0.0.1:$BasePort --network real_sim --minyan-size 10 --shabbat-mode fast --difficulty $Difficulty --data-dir `"$DataRoot\n$i`" --wallet `"$wf`"" `
            -RedirectStandardOutput "$DataRoot\n$i.log" -RedirectStandardError "$DataRoot\n$i.err.log" `
            -PassThru -NoNewWindow
        $procs += $pr
        $nodeProcs += $pr
    }

    # 4. Node 9: CGNAT simulation (connects ONLY via TCP Relay, no --peer)
    $p9Port = $BasePort + 9
    $wf9 = "$DataRoot\miner_9.key"
    $null = (& $exe wallet init --file $wf9)
    $p9 = Start-Process $exe -ArgumentList "node --bind 127.0.0.1 --port $p9Port --web-port 0 --relay 127.0.0.1:$RelayPort --network real_sim --minyan-size 10 --shabbat-mode fast --difficulty $Difficulty --data-dir `"$DataRoot\n9`" --wallet `"$wf9`"" `
        -RedirectStandardOutput "$DataRoot\n9.log" -RedirectStandardError "$DataRoot\n9.err.log" `
        -PassThru -NoNewWindow
    $procs += $p9
    $nodeProcs += $p9

    # Extract Web Dashboard Auth Token
    $tok = ""
    $dashUrl = "http://127.0.0.1:$WebPort"
    for ($w = 0; $w -lt 30; $w++) {
        Start-Sleep -Milliseconds 300
        if (Test-Path "$DataRoot\n0.log") {
            $txt = Get-Content "$DataRoot\n0.log" -Raw -ErrorAction SilentlyContinue
            if ($txt -match "Auth token:\s+([0-9a-fA-F]+)") {
                $tok = $Matches[1]
                $dashUrl = "http://127.0.0.1:$WebPort/?token=$tok"
                break
            }
        }
    }

    Write-Host "Cluster started (10 nodes + CGNAT relay). Logs: $DataRoot\n*.log" -ForegroundColor Green
    Write-Host "Web GUI: $dashUrl" -ForegroundColor Cyan
    if ($OpenBrowser -and $tok -ne "") {
        Start-Process $dashUrl
    }
    Start-Sleep -Seconds 3

    # 5. Create 15 users (even-numbered encrypted) and fund them + Node 0 miner
    $null = (& $exe send --node "127.0.0.1:$BasePort" --from-seed genesis_validator --to $minerAddr --shk 40.00 2>&1)
    Start-Sleep -Seconds 2

    $users = @()
    for ($u = 1; $u -le 15; $u++) {
        $wf = "$DataRoot\user_$u.key"
        $pass = if (($u % 2) -eq 0) { "pass_$u" } else { "" }
        $out = if ($pass) { (& $exe wallet init --file $wf --password $pass) -join "`n" } else { (& $exe wallet init --file $wf) -join "`n" }
        $null = $out -match "ADDRESS:\s+(SHK1\S+)"
        $addr = $Matches[1]
        $users += @{ File = $wf; Addr = $addr; Pass = $pass }
        $r = (& $exe send --node "127.0.0.1:$BasePort" --from-seed genesis_validator --to $addr --shk 20.00 2>&1) -join " "
        Write-Host "Funded user_$u ($($addr.Substring(0,10)).., enc=$($pass -ne '')): $r"
        Start-Sleep -Milliseconds 2500
    }

    # Zero-balance Tzedakah subsidy claim demo
    $poorWf = "$DataRoot\user_subsidy.key"
    $null = (& $exe wallet init --file $poorWf)
    $subRes = (& $exe subsidy --node "127.0.0.1:$BasePort" --from-wallet $poorWf 2>&1) -join " "
    Write-Host "Tzedakah 5 AGR subsidy claim: $subRes" -ForegroundColor DarkYellow

    Write-Host "Starting continuous realistic transaction flow + chaos restart of Node 3 (Ctrl+C to stop)..." -ForegroundColor Green
    $step = 0
    while ($true) {
        $step++
        if ($tok -ne "" -and ($step % 5) -eq 0) {
            $toU = $users | Get-Random
            try {
                $body = "{`"to`":`"$($toU.Addr)`",`"shk`":`"1.25`",`"initial_fee`":20,`"min_fee`":5,`"chutzpah`":30}"
                $ws = Invoke-RestMethod -Uri "http://127.0.0.1:$WebPort/api/send" -Method Post -Headers @{ "X-Shekel-Token" = $tok } -ContentType "application/json" -Body $body
                Write-Host "[#$step WEB-API] miner_0 -> $($toU.Addr.Substring(0,10)).. (1.25 SHK) => tx=$($ws.tx_id.Substring(0,12)).. ($($ws.status))" -ForegroundColor Cyan
            } catch {
                Write-Host "[#$step WEB-API] ERR: $($_.Exception.Message)" -ForegroundColor Red
            }
        } else {
            $from = $users | Get-Random
            $to = $users | Where-Object { $_.Addr -ne $from.Addr } | Get-Random
            $np = $BasePort + (Get-Random -Minimum 0 -Maximum 10)
            $amt = "{0:N2}" -f ((Get-Random -Minimum 15 -Maximum 250) / 100.0)
            if ($from.Pass) {
                $res = (& $exe send --node "127.0.0.1:$np" --from-wallet $from.File --password $from.Pass --to $to.Addr --shk $amt 2>&1) -join " "
            } else {
                $res = (& $exe send --node "127.0.0.1:$np" --from-wallet $from.File --to $to.Addr --shk $amt 2>&1) -join " "
            }
            Write-Host "[#$step node:$np] $($from.Addr.Substring(0,10)).. -> $($to.Addr.Substring(0,10)).. ($amt SHK) => $res"
        }

        if (($step % 15) -eq 0) {
            Write-Host "[CHAOS] Restarting Node 3 (port $($BasePort + 3)) to verify snapshot + blocks.log recovery..." -ForegroundColor Yellow
            if ($nodeProcs[3] -and -not $nodeProcs[3].HasExited) {
                Stop-Process -Id $nodeProcs[3].Id -Force -ErrorAction SilentlyContinue
            }
            Start-Sleep -Seconds 3
            $p3 = $BasePort + 3
            $nodeProcs[3] = Start-Process $exe -ArgumentList "node --bind 127.0.0.1 --port $p3 --web-port 0 --peer 127.0.0.1:$BasePort --network real_sim --minyan-size 10 --shabbat-mode fast --difficulty $Difficulty --data-dir `"$DataRoot\n3`" --wallet `"$DataRoot\miner_3.key`"" `
                -RedirectStandardOutput "$DataRoot\n3_r.log" -RedirectStandardError "$DataRoot\n3_r.err.log" `
                -PassThru -NoNewWindow
            $procs += $nodeProcs[3]
        }

        Start-Sleep -Seconds 2
    }
} finally {
    Write-Host "Stopping cluster processes..." -ForegroundColor Yellow
    foreach ($pr in $procs) {
        if ($pr -and -not $pr.HasExited) {
            Stop-Process -Id $pr.Id -Force -ErrorAction SilentlyContinue
        }
    }
}
