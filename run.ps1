<#
.SYNOPSIS
  Start the IIoT intrusion-detection dashboard on Windows with the settings
  needed for live capture and the device simulator.

.DESCRIPTION
  Fills in the capture and simulator environment variables when they are not
  already set, creates the virtual environment on first run, then starts the
  Waitress server (`python -m backend.serve`). Double-clicking run.bat does the
  same and opens the browser when the application is ready.

  The application's packages (TensorFlow among them) need a 64-bit Python 3.11,
  3.12 or 3.13. The script looks for one on this computer, whatever "python"
  means on it. When there is none (for example only Python 3.14 is installed),
  it downloads the official Python 3.12 into the folder .python inside this
  folder: nothing is installed on the computer and no administrator rights are
  needed. An environment that was created with an unsupported Python, or whose
  package installation did not finish, is repaired automatically.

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
    [string]$Bundle = "",
    # Open the application in the browser as soon as it answers (run.bat sets this).
    [switch]$OpenBrowser
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

# ------------------------------------------------------------------ Python
# TensorFlow 2.21 and the pinned pandas publish packages for these versions only.
# The first one found, in this order, is used.
$SupportedPython = @("3.12", "3.13", "3.11")
# Downloaded only when no supported Python is installed: the official python.org build,
# as published on nuget.org. It needs no installer and no administrator rights.
$PrivatePythonVersion = "3.12.10"
$PrivatePythonSha256 = "0EB85C2DFCCCCF1B17352DE4C397F69194035B7D37149EACC16F1147D93DE3B8"
$PrivatePythonFolder = Join-Path $PSScriptRoot ".python"

function Stop-WithMessage([string[]]$Lines) {
    Write-Host ""
    foreach ($line in $Lines) { Write-Host $line -ForegroundColor Red }
    exit 1
}

function Get-PythonVersion([string]$Executable) {
    # "3.12" for a working 64-bit interpreter; nothing for anything else.
    $ErrorActionPreference = "Continue"
    try {
        $answer = & $Executable -c "import sys; print('%d.%d %d' % (sys.version_info[0], sys.version_info[1], sys.maxsize > 2**32))" 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $answer) { return $null }
        $parts = "$answer".Trim().Split(" ")
        if ($parts.Count -ne 2 -or $parts[1] -ne "1") { return $null }
        return $parts[0]
    }
    catch { return $null }
}

function Find-SupportedPython {
    $ErrorActionPreference = "Continue"
    $candidates = New-Object System.Collections.Generic.List[string]
    # 1. The private copy this script downloaded on an earlier start.
    $candidates.Add((Join-Path $PrivatePythonFolder "tools\python.exe"))
    # 2. The Python launcher knows every installed version.
    if (Get-Command py -ErrorAction SilentlyContinue) {
        foreach ($version in $SupportedPython) {
            try {
                $found = & py "-$version" -c "import sys; print(sys.executable)" 2>$null
                if ($LASTEXITCODE -eq 0 -and $found) { $candidates.Add("$found".Trim()) }
            }
            catch { }
        }
    }
    # 3. The usual installation folders, for computers without the launcher.
    foreach ($version in $SupportedPython) {
        $folder = "Python" + $version.Replace(".", "")
        foreach ($root in @((Join-Path $env:LOCALAPPDATA "Programs\Python"), $env:ProgramFiles, "C:\")) {
            if ($root) { $candidates.Add((Join-Path (Join-Path $root $folder) "python.exe")) }
        }
    }
    # 4. Whatever "python" is on PATH (often a newer, unsupported version).
    foreach ($name in @("python", "python3")) {
        $command = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($command) { $candidates.Add($command.Source) }
    }
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) {
            if ($SupportedPython -contains (Get-PythonVersion $candidate)) { return $candidate }
        }
    }
    return $null
}

function Install-PrivatePython {
    $address = "https://api.nuget.org/v3-flatcontainer/python/$PrivatePythonVersion/python.$PrivatePythonVersion.nupkg"
    $archive = Join-Path $PSScriptRoot ".python-download.zip"
    Write-Host "No Python 3.11, 3.12 or 3.13 was found on this computer."
    Write-Host "Downloading Python $PrivatePythonVersion for this application only (14 MB, into the folder .python) ..."
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = "SilentlyContinue"
        Invoke-WebRequest -Uri $address -OutFile $archive -UseBasicParsing
        $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
        if ($hash -ne $PrivatePythonSha256) { throw "The downloaded file is damaged (unexpected checksum)." }
        if (Test-Path -LiteralPath $PrivatePythonFolder) { Remove-Item -LiteralPath $PrivatePythonFolder -Recurse -Force }
        Expand-Archive -LiteralPath $archive -DestinationPath $PrivatePythonFolder -Force
    }
    catch {
        Stop-WithMessage @(
            "Python could not be downloaded: $($_.Exception.Message)",
            "Check the internet connection and start again, or install Python 3.12 (64-bit) from",
            "https://www.python.org/downloads/release/python-31210/ and start again.",
            "A newer Python such as 3.14 can stay installed; it is simply not used."
        )
    }
    finally {
        if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force }
    }
    $python = Join-Path $PrivatePythonFolder "tools\python.exe"
    if ($SupportedPython -notcontains (Get-PythonVersion $python)) {
        Stop-WithMessage @("The downloaded Python does not start on this computer.",
            "Install Python 3.12 (64-bit) from https://www.python.org/downloads/release/python-31210/ and start again.")
    }
    return $python
}

$pythonPath = Join-Path $VenvPath "Scripts\python.exe"
$requirements = "backend\requirements.txt"

# An environment made with an unsupported Python (or one that no longer starts) is replaced.
if (Test-Path -LiteralPath $VenvPath) {
    $environmentVersion = if (Test-Path -LiteralPath $pythonPath) { Get-PythonVersion $pythonPath } else { $null }
    if ($SupportedPython -notcontains $environmentVersion) {
        $found = if ($environmentVersion) { "Python $environmentVersion" } else { "a Python that does not start" }
        Write-Host "The environment in $VenvPath uses $found, which the application's packages do not support."
        Write-Host "Replacing it with a supported one."
        Remove-Item -LiteralPath $VenvPath -Recurse -Force
    }
}

if (-not (Test-Path -LiteralPath $pythonPath)) {
    $basePython = Find-SupportedPython
    if (-not $basePython) { $basePython = Install-PrivatePython }
    Write-Host "Creating the Python environment in $VenvPath with Python $(Get-PythonVersion $basePython) ($basePython)."
    & $basePython -m venv $VenvPath
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $pythonPath)) {
        Stop-WithMessage @("Could not create the Python environment in $VenvPath.")
    }
}

# Packages: installed on the first start, and again when the list of requirements changes
# or an earlier installation did not finish.
$requirementsMarker = Join-Path $VenvPath ".requirements-installed"
$requirementsHash = (Get-FileHash -LiteralPath $requirements -Algorithm SHA256).Hash
$installedHash = if (Test-Path -LiteralPath $requirementsMarker) { "$(Get-Content -LiteralPath $requirementsMarker -Raw)".Trim() } else { "" }
if ($installedHash -ne $requirementsHash) {
    # An environment from an earlier version of this script may hold every package already.
    $checkPinned = @'
import re, sys
from importlib import metadata
complete = True
for line in open(sys.argv[1], encoding='utf-8'):
    pinned = re.match(r'\s*([A-Za-z0-9_.-]+)==([^\s#]+)', line)
    if pinned:
        try:
            complete = complete and metadata.version(pinned.group(1)) == pinned.group(2)
        except metadata.PackageNotFoundError:
            complete = False
sys.exit(0 if complete else 1)
'@
    & $pythonPath -c $checkPinned $requirements
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Installing the required packages. The first time this downloads about 600 MB and takes several minutes."
        & $pythonPath -m pip install --disable-pip-version-check --only-binary=:all: -r $requirements
        if ($LASTEXITCODE -ne 0) {
            Stop-WithMessage @(
                "Installing the packages of $requirements failed; the messages above give the reason.",
                "Check the internet connection and the free disk space (2 GB), then start again."
            )
        }
    }
    Set-Content -LiteralPath $requirementsMarker -Value $requirementsHash -Encoding ASCII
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

$applicationAddress = "http://localhost:$PortNumber"
# The script itself asks the server by number: Windows PowerShell first tries IPv6 for
# "localhost" and loses two seconds on every request.
$probeHost = if ($BindAddress -eq "0.0.0.0" -or $BindAddress -eq "localhost") { "127.0.0.1" } else { $BindAddress }
$probeAddress = "http://${probeHost}:$PortNumber"

# An application that is already running is not started twice.
$portInUse = $false
$probe = New-Object System.Net.Sockets.TcpClient
try {
    $probe.Connect($probeHost, $PortNumber)
    $portInUse = $true
}
catch { }
finally { $probe.Close() }
if ($portInUse) {
    $alreadyRunning = $false
    try {
        $health = Invoke-WebRequest -Uri "$probeAddress/api/health" -UseBasicParsing -TimeoutSec 5
        $alreadyRunning = $health.Content -match '"models_available"'
    }
    catch { }
    if ($alreadyRunning) {
        Write-Host "The application is already running: $applicationAddress"
        if ($OpenBrowser) { Start-Process $applicationAddress }
        exit 0
    }
    Stop-WithMessage @(
        "Port $PortNumber is used by another program, so the application cannot start on it.",
        "Close that program, or start on another port: .\run.ps1 -PortNumber 5002"
    )
}

Write-Host "Settings: capture authorized, simulator enabled, listening on ${BindAddress}:${PortNumber}"
Write-Host "Open $applicationAddress and sign in. Stop the application with Ctrl+C."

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

if ($OpenBrowser) {
    # Loading the models takes up to a minute; the browser opens when the server answers.
    $waitAndOpen = "for (`$attempt = 0; `$attempt -lt 240; `$attempt++) { " +
        "try { Invoke-WebRequest -Uri '$probeAddress/api/health' -UseBasicParsing -TimeoutSec 3 | Out-Null; " +
        "Start-Process '$applicationAddress'; break } catch { Start-Sleep -Seconds 1 } }"
    Start-Process powershell -WindowStyle Hidden -ArgumentList @("-NoProfile", "-Command", $waitAndOpen) | Out-Null
}

& $pythonPath -m backend.serve
exit $LASTEXITCODE
