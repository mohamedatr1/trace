# Start the local Tor sidecar for TRACE dark-web collection.
# Expects the expert bundle at apps/api/tools/tor/tor.exe
# (run: .venv\Scripts\python.exe scripts\download_tor.py first).
$ErrorActionPreference = "Stop"
$apiRoot = Split-Path $PSScriptRoot -Parent
$exe = Join-Path $apiRoot "tools\tor\tor.exe"
if (-not (Test-Path $exe)) {
    throw "tor.exe not found at $exe - run scripts\download_tor.py first."
}
$dataDir = Join-Path $env:TEMP "trace-tor\data"
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
$existing = Get-NetTCPConnection -LocalPort 9050 -State Listen -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Tor SOCKS already listening on 127.0.0.1:9050 (pid $($existing[0].OwningProcess))"
    exit 0
}
$proc = Start-Process -FilePath $exe `
    -ArgumentList "--SocksPort 127.0.0.1:9050", "--DataDirectory", "`"$dataDir`"", "--quiet" `
    -WindowStyle Hidden -PassThru
$proc.Id | Set-Content -Path (Join-Path $env:TEMP "trace-tor\tor.pid")
Write-Host "Tor starting (pid $($proc.Id)), waiting for SOCKS 9050..."
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    if (Get-NetTCPConnection -LocalPort 9050 -State Listen -ErrorAction SilentlyContinue) {
        Write-Host "Tor SOCKS listening on 127.0.0.1:9050. First circuit may take ~10-30s."
        exit 0
    }
    if ($proc.HasExited) { throw "Tor exited early with code $($proc.ExitCode)" }
}
Write-Warning "Tor pid $($proc.Id) still bootstrapping; check scripts\tor_stop.ps1 cleanup."

