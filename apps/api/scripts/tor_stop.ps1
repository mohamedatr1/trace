# Stop the local TRACE Tor sidecar started by tor_start.ps1.
$pidFile = Join-Path $env:TEMP "trace-tor\tor.pid"
if (Test-Path $pidFile) {
    $pidValue = Get-Content $pidFile -ErrorAction SilentlyContinue
    if ($pidValue) {
        Stop-Process -Id ([int]$pidValue) -Force -ErrorAction SilentlyContinue
        Write-Host "Stopped Tor pid $pidValue"
        Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
        exit 0
    }
}
$conn = Get-NetTCPConnection -LocalPort 9050 -State Listen -ErrorAction SilentlyContinue
if ($conn) {
    Stop-Process -Id $conn[0].OwningProcess -Force -ErrorAction SilentlyContinue
    Write-Host "Stopped Tor pid $($conn[0].OwningProcess)"
} else {
    Write-Host "No TRACE Tor process found on 9050."
}

