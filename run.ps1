<#
.SYNOPSIS
  Start the IIoT intrusion-detection dashboard on Windows with the settings
  needed for live capture and the device simulator.

.DESCRIPTION
  Fills in the capture and simulator environment variables when they are not
  already set, creates the virtual environment on first run, then starts the
  Waitress server (`python -m backend.serve`).

  The trained model is delivered separately as a bundle named like
  ciciot2023_artifacts_final-03.zip. Put it in this folder (or pass -Bundle):
  the script installs the newest one before starting, unless exactly that
  model is installed already, and stops with instructions when there is no
  model at all.

  Live capture on Windows needs the Npcap driver (https://npcap.com), installed
  with "Support loopback traffic" for the test environment. Administrator rights
  are needed only when Npcap was installed with "Restrict Npcap driver's access
  to Administrators only". The script checks all three and prints a note only
  when something stands in the way of capture.

.EXAMPLE
  .\run.ps1

.EXAMPLE
  .\run.ps1 -BindAddress 0.0.0.0 -PortNumber 5001

.EXAMPLE
  .\run.ps1 -InterfaceName "\Device\NPF_Loopback"

.EXAMPLE
  .\run.ps1 -Bundle "$HOME\Downloads\ciciot2023_artifacts_final-03.zip"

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
    [string]$InterfaceName = "",
    # Model bundle (.zip) to install. Empty looks for ciciot*.zip in this folder.
    [string]$Bundle = ""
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

# The trained model: install the bundle placed in this folder (or -Bundle) when it is new.
$setupArguments = @("-m", "backend.artifacts", "--setup", "--folder", $PSScriptRoot)
if ($Bundle) { $setupArguments += @("--bundle", $Bundle) }
& $pythonPath @setupArguments
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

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

# Live capture: what Npcap allows on this computer. Silent when capture will work.
$npcapService = Get-Service -Name npcap -ErrorAction SilentlyContinue
if (-not $npcapService) {
    Write-Host "Note: Npcap is not installed, so live capture is unavailable (CSV upload still works)."
    Write-Host "      Install it from https://npcap.com with 'Support loopback traffic' ticked."
}
else {
    if ($npcapService.Status -ne "Running") {
        Write-Host "Note: the Npcap driver is installed but not running, so live capture will fail."
        Write-Host "      Restart the computer or run 'sc.exe start npcap' as Administrator."
    }
    $npcapSettings = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\npcap\Parameters" `
        -ErrorAction SilentlyContinue
    $principal = [Security.Principal.WindowsPrincipal]::new(
        [Security.Principal.WindowsIdentity]::GetCurrent())
    $isAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($npcapSettings -and $npcapSettings.AdminOnly -eq 1 -and -not $isAdministrator) {
        Write-Host "Note: Npcap allows capture by administrators only. Run PowerShell as Administrator to capture."
    }
    if ($npcapSettings -and $npcapSettings.LoopbackSupport -eq 0) {
        Write-Host "Note: Npcap was installed without loopback support, so the test environment cannot capture"
        Write-Host "      its simulated devices. Reinstall Npcap with 'Support loopback traffic' ticked."
    }
}

& $pythonPath -m backend.serve
exit $LASTEXITCODE
