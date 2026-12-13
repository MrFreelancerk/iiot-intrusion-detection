<#
.SYNOPSIS
  Start the IIoT intrusion-detection dashboard on Windows with the settings
  needed for live capture and the device simulator.

.DESCRIPTION
  Fills in the capture and simulator environment variables when they are not
  already set, creates the virtual environment on first run, then starts the
  Waitress server (`python -m backend.serve`).

  Loopback capture on Windows needs Npcap installed (https://npcap.com). Run
  PowerShell as Administrator if the adapter is not visible without it.

.EXAMPLE
  .\run.ps1

.EXAMPLE
  .\run.ps1 -BindAddress 0.0.0.0 -PortNumber 5001

.EXAMPLE
  .\run.ps1 -InterfaceName "\Device\NPF_Loopback"

  "powershell -NoProfile -ExecutionPolicy Bypass -File .\run.ps1"
#>
[CmdletBinding()]
param(
    # Virtual environment folder. A venv only runs on the OS that created it.
    [string]$VenvPath = ".venv-win",
    # Address Waitress listens on. Empty uses IIOT_HOST, else 127.0.0.1.
    [string]$BindAddress = "",
    # Port. 0 uses IIOT_PORT, else 5001.
    [int]$PortNumber = 0,
    # Optional capture interface. Empty lets the monitoring page choose the
    # loopback adapter for you.
    [string]$InterfaceName = ""
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$pythonPath = Join-Path $VenvPath "Scripts\python.exe"
if (-not (Test-Path -LiteralPath $pythonPath)) {
    Write-Host "No virtual environment at $VenvPath."
    Write-Host "Creating it and installing backend\requirements.txt (first run only, several minutes)."
    if (Get-Command python -ErrorAction SilentlyContinue) {
        & python -m venv $VenvPath
    }
    elseif (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3 -m venv $VenvPath
    }
    else {
        throw "Python 3.11 to 3.13 was not found on PATH. Install it from https://www.python.org/downloads/ first."
    }
    if ($LASTEXITCODE -ne 0) { throw "Could not create the virtual environment in $VenvPath." }
    & $pythonPath -m pip install --quiet --upgrade pip
    & $pythonPath -m pip install -r backend\requirements.txt
    if ($LASTEXITCODE -ne 0) { throw "Installing backend\requirements.txt failed." }
}

if (-not $BindAddress) {
    $BindAddress = if ($env:IIOT_HOST) { $env:IIOT_HOST } else { "127.0.0.1" }
}
if ($PortNumber -le 0) {
    $PortNumber = if ($env:IIOT_PORT) { [int]$env:IIOT_PORT } else { 5001 }
}
if ($InterfaceName) { $env:IIOT_CAPTURE_INTERFACE = $InterfaceName }

# Authorized capture and the loopback device simulator. Both are safe defaults
# for a demo laptop: the simulator only talks between 127.0.10.x addresses, and
# the monitoring page selects the loopback adapter for you.
if (-not $env:IIOT_CAPTURE_AUTHORIZED) { $env:IIOT_CAPTURE_AUTHORIZED = "true" }
if (-not $env:IIOT_SIMULATOR_ENABLED) { $env:IIOT_SIMULATOR_ENABLED = "true" }
$env:IIOT_HOST = $BindAddress
$env:IIOT_PORT = "$PortNumber"

Write-Host "Settings: capture authorized, simulator enabled, listening on ${BindAddress}:${PortNumber}"
Write-Host "Open http://localhost:$PortNumber and sign in."

if ($BindAddress -ne "127.0.0.1" -and $BindAddress -ne "localhost") {
    Write-Host "Note: the app is reachable from the network. Use a test network only."
}

$principal = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent())
$isAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdministrator) {
    Write-Host "Note: not running as Administrator. Loopback capture needs Npcap installed."
}

& $pythonPath -m backend.serve
exit $LASTEXITCODE
