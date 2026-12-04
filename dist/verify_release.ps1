param([switch]$Generate)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$manifest = Join-Path $here "SHA256SUMS.txt"
$targets = @(
    "shekeld.exe",
    "gui\index.html",
    "seeds.txt",
    "LICENSE",
    "Launch_ShekelChain_GUI.ps1",
    "ShekelChain.bat",
    "Join_Network.bat",
    "START_HERE.txt"
)

if ($Generate) {
    $lines = foreach ($rel in $targets) {
        $full = Join-Path $here $rel
        if (-not (Test-Path $full)) { throw "Missing release artifact: $full" }
        $h = (Get-FileHash -Path $full -Algorithm SHA256).Hash.ToLowerInvariant()
        "$h  $rel"
    }
    $lines | Set-Content -Path $manifest -Encoding UTF8
    Write-Host "MANIFEST_GENERATED: $manifest"
    exit 0
}

if (-not (Test-Path $manifest)) { throw "Missing manifest: $manifest" }
$ok = $true
foreach ($line in Get-Content $manifest) {
    if ($line -match "^([0-9a-fA-F]{64})\s+(.+)$") {
        $expected = $Matches[1].ToLowerInvariant()
        $rel = $Matches[2].Trim()
        $full = Join-Path $here $rel
        if (-not (Test-Path $full)) {
            Write-Host "FAIL_MISSING: $rel" -ForegroundColor Red
            $ok = $false
            continue
        }
        $actual = (Get-FileHash -Path $full -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            Write-Host "FAIL_HASH: $rel" -ForegroundColor Red
            $ok = $false
        } else {
            Write-Host "OK: $rel ($actual)" -ForegroundColor Green
        }
    }
}
if (-not $ok) { exit 1 }
Write-Host "RELEASE_INTEGRITY_VERIFIED"
