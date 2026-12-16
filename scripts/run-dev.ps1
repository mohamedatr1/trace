#requires -Version 5.1
<#
.SYNOPSIS
    TRACE local development launcher (Windows PowerShell).

.DESCRIPTION
    Starts the TRACE backend (uvicorn on 127.0.0.1:8000) in a new PowerShell
    window and the frontend (Next.js dev server on port 3000) in another.

    - Requires an existing Python virtualenv at apps/api/.venv; prints creation
      instructions and exits if it is missing.
    - Loads `.env.local` (root, then apps/api/.env.local) into the backend
      process environment if present. Existing process env vars win.
    - Waits for GET /health on the backend before starting the frontend.
    - No container tooling is used.

.PARAMETER NoFrontend
    Start only the backend (skip the Next.js dev server).

.PARAMETER SkipHealthWait
    Do not wait for /health before continuing (not recommended).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\run-dev.ps1
#>
[CmdletBinding()]
param(
    [switch]$NoFrontend,
    [switch]$SkipHealthWait,
    [int]$BackendPort = 8000,
    [int]$WebPort = 3000
)

$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$apiDir = Join-Path $repoRoot 'apps\api'
$webDir = Join-Path $repoRoot 'apps\web'
$venvDir = Join-Path $apiDir '.venv'
$venvPython = Join-Path $venvDir 'Scripts\python.exe'
$backendUrl = "http://127.0.0.1:$BackendPort"
$healthUrl = "$backendUrl/health"
$frontendUrl = "http://localhost:$WebPort"

function Write-Step([string]$Message) {
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Import-DotEnvFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    Write-Step "Loading environment from $Path"
    foreach ($rawLine in Get-Content -LiteralPath $Path) {
        $line = $rawLine.Trim()
        if (-not $line -or $line.StartsWith('#')) { continue }
        if ($line.StartsWith('export ')) { $line = $line.Substring(7).Trim() }
        $idx = $line.IndexOf('=')
        if ($idx -lt 1) { continue }
        $key = $line.Substring(0, $idx).Trim()
        $value = $line.Substring($idx + 1).Trim()
        if ($value.Length -ge 2) {
            $first = $value[0]
            $last = $value[$value.Length - 1]
            if (($first -eq '"' -and $last -eq '"') -or ($first -eq "'" -and $last -eq "'")) {
                $value = $value.Substring(1, $value.Length - 2)
            }
        }
        # Do not override variables already set in the caller's environment.
        if ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($key, 'Process'))) {
            [Environment]::SetEnvironmentVariable($key, $value, 'Process')
        }
    }
    return $true
}

# --- Preflight: backend venv ------------------------------------------------
if (-not (Test-Path -LiteralPath $venvPython)) {
    Write-Host 'ERROR: Backend virtualenv not found at apps\api\.venv' -ForegroundColor Red
    Write-Host ''
    Write-Host 'Create it first (from the repository root):' -ForegroundColor Yellow
    Write-Host '  cd apps\api'
    Write-Host '  python -m venv .venv'
    Write-Host '  .\.venv\Scripts\python.exe -m pip install --upgrade pip'
    Write-Host '  .\.venv\Scripts\python.exe -m pip install -r requirements.txt'
    Write-Host '  cd ..\..'
    Write-Host ''
    Write-Host 'Then re-run: powershell -ExecutionPolicy Bypass -File scripts\run-dev.ps1'
    exit 1
}

if (-not (Test-Path -LiteralPath (Join-Path $apiDir 'app\main.py'))) {
    Write-Host 'ERROR: apps\api\app\main.py not found. Run this script from the TRACE repository.' -ForegroundColor Red
    exit 1
}

# --- Environment ------------------------------------------------------------
# Root .env.local first, then apps/api/.env.local (fills anything still unset).
[void](Import-DotEnvFile (Join-Path $repoRoot '.env.local'))
[void](Import-DotEnvFile (Join-Path $apiDir '.env.local'))

# --- Backend ----------------------------------------------------------------
Write-Step "Starting TRACE API on $backendUrl (new window)"
$backendCommand = "& '$venvPython' -m uvicorn app.main:app --host 127.0.0.1 --port $BackendPort"
Start-Process -FilePath 'powershell.exe' `
    -WorkingDirectory $apiDir `
    -ArgumentList @('-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $backendCommand) | Out-Null

if (-not $SkipHealthWait) {
    Write-Step "Waiting for $healthUrl ..."
    $healthy = $false
    for ($i = 0; $i -lt 90; $i++) {
        try {
            $resp = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 2 -ErrorAction Stop
            if ($resp.status -eq 'ok') { $healthy = $true; break }
        } catch {
            # Backend still starting.
        }
        Start-Sleep -Milliseconds 1000
    }
    if (-not $healthy) {
        Write-Host "ERROR: API did not become healthy at $healthUrl within 90 seconds." -ForegroundColor Red
        Write-Host 'Check the backend window for startup errors (port already in use, missing deps, DB error).'
        exit 1
    }
    Write-Host 'Backend health check: OK' -ForegroundColor Green
}

# --- Frontend ---------------------------------------------------------------
if (-not $NoFrontend) {
    if (-not (Test-Path -LiteralPath (Join-Path $webDir 'package.json'))) {
        Write-Host 'WARNING: apps\web\package.json not found — skipping frontend.' -ForegroundColor Yellow
    } else {
        if (-not (Test-Path -LiteralPath (Join-Path $webDir 'node_modules'))) {
            Write-Host 'NOTE: apps\web\node_modules is missing — run "npm install" in apps\web if the dev server fails.' -ForegroundColor Yellow
        }
        Write-Step "Starting TRACE web on $frontendUrl (new window)"
        $frontendCommand = "`$env:NEXT_PUBLIC_API_URL = '$backendUrl'; npm run dev -- --port $WebPort --hostname 127.0.0.1"
        Start-Process -FilePath 'powershell.exe' `
            -WorkingDirectory $webDir `
            -ArgumentList @('-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $frontendCommand) | Out-Null
    }
}

# --- URLs -------------------------------------------------------------------
Write-Host ''
Write-Host 'TRACE dev stack' -ForegroundColor Green
Write-Host "  Web UI:          $frontendUrl"
Write-Host "  API:             $backendUrl"
Write-Host "  Health:          $healthUrl"
Write-Host "  API docs:        $backendUrl/docs"
Write-Host "  Egress status:   $backendUrl/api/v1/egress  (authenticated bearer token; shows proxy/Tor/DNS mode)"
Write-Host ''
Write-Host 'IP concealment tips:'
Write-Host '  - Clearnet proxy: set TRACE_PROXY_URL in .env.local (otherwise collectors run DIRECT and expose your IP).'
Write-Host '  - Tor: start Tor via the backend-lane scripts apps\api\scripts\tor_start.ps1 (stop: tor_stop.ps1),'
Write-Host '    keep TRACE_TOR_SOCKS_URL=socks5h://127.0.0.1:9050, and verify the Dark Web view / egress panel.'
Write-Host '  - Optional DoH: set TRACE_USE_DOH in .env.local.'
Write-Host '  - LLM keys: keep LLM_API_KEY only in local .env.local — never commit or share it.'
Write-Host ''
Write-Host 'Close the two spawned PowerShell windows (or Ctrl+C inside them) to stop the services.'
