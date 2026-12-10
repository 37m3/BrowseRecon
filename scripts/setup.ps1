<#
.SYNOPSIS
  Checks whether BrowseRecon is ready to run on this Windows machine and installs what is missing.

.DESCRIPTION
  Safe to run again at any time: it only installs what a check finds missing.
    1. Python 3.10+          (installs Python 3.12 with winget, per-user, if missing)
    2. .venv in the repo     (created if missing)
    3. Python packages       (browserecon, jinja2, psutil, openpyxl, pytest; optional pyhindsight, volatility3)
    4. The Sleuth Kit        (optional; official Windows build from the sleuthkit GitHub releases,
                              unpacked to -TskDir and added to the user PATH)
    5. browserecon deps      (final report)
  Exit code 0 = ready (core works), 1 = not ready.

.PARAMETER CheckOnly
  Only check and report. Installs nothing.
.PARAMETER CoreOnly
  Skip the optional tools (Hindsight, Volatility 3, The Sleuth Kit).
.PARAMETER Yes
  Do not ask before installing, and pass the winget agreement flags (non-interactive).
.PARAMETER TskDir
  Where to unpack The Sleuth Kit. Default C:\tools\tsk.
.PARAMETER RunTests
  Also run the test suite at the end.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\setup.ps1 -CheckOnly
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$CoreOnly,
    [switch]$Yes,
    [string]$TskDir = "C:\tools\tsk",
    [switch]$RunTests
)

# Continue, not Stop: in Windows PowerShell 5.1 a native tool writing to stderr would otherwise throw.
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Repo = Split-Path -Parent $PSScriptRoot
$VenvPy = Join-Path $Repo ".venv\Scripts\python.exe"
$TskFallback = "https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-4.15.0/sleuthkit-4.15.0-win32.zip"
$Results = New-Object System.Collections.Generic.List[object]

function Add-Result($Item, $Status, $Detail) {
    $Results.Add([pscustomobject]@{ Item = $Item; Status = $Status; Detail = $Detail })
    $color = @{ OK = "Green"; INSTALLED = "Cyan"; MISSING = "Yellow"; FAILED = "Red"; SKIPPED = "DarkGray" }[$Status]
    Write-Host ("  [{0,-9}] {1,-14} {2}" -f $Status, $Item, $Detail) -ForegroundColor $color
}

function Confirm-Install($What) {
    if ($CheckOnly) { return $false }
    if ($Yes) { return $true }
    $a = Read-Host "Install $What now? [Y/n]"
    return ($a -eq "" -or $a -match "^[Yy]")
}

function Update-SessionPath {
    $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" +
                [Environment]::GetEnvironmentVariable("Path", "User")
}

function Get-PythonVersion($Exe, $PreArgs) {
    try {
        $v = & $Exe @PreArgs -c "import sys; print('%d.%d.%d' % sys.version_info[:3])" 2>$null
        if ($LASTEXITCODE -eq 0 -and $v) { return [version]($v.Trim()) }
    } catch { }
    return $null
}

function Find-Python {
    # Returns @{Exe=..; Args=..; Version=..} for a real Python >= 3.10, or $null.
    $candidates = @()
    if (Get-Command py -ErrorAction SilentlyContinue) { $candidates += ,@("py", @("-3")) }
    $p = Get-Command python -ErrorAction SilentlyContinue
    if ($p -and $p.Source -notlike "*\WindowsApps\*") { $candidates += ,@($p.Source, @()) }  # skip the Store alias
    foreach ($c in $candidates) {
        $ver = Get-PythonVersion $c[0] $c[1]
        if ($ver -and $ver -ge [version]"3.10") { return @{ Exe = $c[0]; Args = $c[1]; Version = $ver } }
    }
    return $null
}

function Test-Module($Module) {
    & $VenvPy -c "import $Module" 2>$null
    return ($LASTEXITCODE -eq 0)
}

function Find-Fls {
    $f = Get-Command fls -ErrorAction SilentlyContinue
    if ($f) { return $f.Source }
    if (Test-Path $TskDir) {
        $hit = Get-ChildItem $TskDir -Recurse -Filter fls.exe -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    return $null
}

function Add-UserPath($Dir) {
    $user = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $user) { $user = "" }
    if (($user -split ";") -notcontains $Dir) {
        [Environment]::SetEnvironmentVariable("Path", ($user.TrimEnd(";") + ";" + $Dir).TrimStart(";"), "User")
    }
    if (($env:Path -split ";") -notcontains $Dir) { $env:Path += ";" + $Dir }
}

Write-Host "BrowseRecon readiness check  (repo: $Repo)" -ForegroundColor White
if ($CheckOnly) { Write-Host "Check only: nothing will be installed." -ForegroundColor DarkGray }

# 0. Platform ------------------------------------------------------------------------------------
if ($env:OS -ne "Windows_NT") { Add-Result "Windows" "FAILED" "This script is for Windows."; exit 1 }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Add-Result "Windows" "OK" ("{0}; PowerShell {1}; admin: {2}" -f [Environment]::OSVersion.VersionString,
           $PSVersionTable.PSVersion, $isAdmin)
if (-not (Test-Path (Join-Path $Repo "pyproject.toml"))) {
    Add-Result "Repository" "FAILED" "pyproject.toml not found next to scripts\. Run this from the BrowseRecon folder."
    exit 1
}

# 1. Python --------------------------------------------------------------------------------------
$py = Find-Python
if ($py) {
    Add-Result "Python" "OK" ("{0} ({1})" -f $py.Version, $py.Exe)
} elseif (Confirm-Install "Python 3.12 (winget, per-user)") {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        Add-Result "Python" "FAILED" "winget not found. Install Python 3.10+ from https://www.python.org/downloads/windows/ and run this again."
        exit 1
    }
    $wa = @("install", "--exact", "--id", "Python.Python.3.12", "--scope", "user", "--silent")
    if ($Yes) { $wa += @("--accept-package-agreements", "--accept-source-agreements") }
    & winget @wa
    Update-SessionPath
    $py = Find-Python
    if ($py) { Add-Result "Python" "INSTALLED" ("{0} ({1})" -f $py.Version, $py.Exe) }
    else { Add-Result "Python" "FAILED" "Installed, but not found yet. Open a new PowerShell window and run this again."; exit 1 }
} else {
    Add-Result "Python" "MISSING" "Python 3.10+ is required."
}

$git = Get-Command git -ErrorAction SilentlyContinue
if ($git) { Add-Result "Git" "OK" "(optional; only needed to clone or update)" }
else { Add-Result "Git" "SKIPPED" "Not installed (optional; only needed to clone or update)." }

# 2. Virtual environment --------------------------------------------------------------------------
if (Test-Path $VenvPy) {
    Add-Result ".venv" "OK" $VenvPy
} elseif ($py -and (Confirm-Install "a virtual environment in .venv")) {
    $pa = $py.Args
    & $py.Exe @pa -m venv (Join-Path $Repo ".venv")
    if (Test-Path $VenvPy) { Add-Result ".venv" "INSTALLED" $VenvPy } else { Add-Result ".venv" "FAILED" "python -m venv failed" }
} else {
    Add-Result ".venv" "MISSING" "No virtual environment."
}

# 3. Python packages ------------------------------------------------------------------------------
if (Test-Path $VenvPy) {
    $core = [ordered]@{ browserecon = "browserecon"; jinja2 = "jinja2"; psutil = "psutil"; openpyxl = "openpyxl"; pytest = "pytest" }
    $opt = [ordered]@{ pyhindsight = "hindsight"; volatility3 = "volatility3" }
    $missingCore = @($core.Keys | Where-Object { -not (Test-Module $_) })
    $missingOpt = @()
    if (-not $CoreOnly) { $missingOpt = @($opt.Keys | Where-Object { -not (Test-Module $_) }) }

    if ($missingCore.Count -eq 0) { Add-Result "Core packages" "OK" "browserecon, jinja2, psutil, openpyxl, pytest" }
    elseif (Confirm-Install ("core packages: " + ($missingCore -join ", "))) {
        & $VenvPy -m pip install --disable-pip-version-check -q --upgrade pip
        & $VenvPy -m pip install --disable-pip-version-check -q -e "$Repo[dev]"
        $still = @($core.Keys | Where-Object { -not (Test-Module $_) })
        if ($still.Count -eq 0) { Add-Result "Core packages" "INSTALLED" ($missingCore -join ", ") }
        else { Add-Result "Core packages" "FAILED" ("still missing: " + ($still -join ", ")) }
    } else { Add-Result "Core packages" "MISSING" ($missingCore -join ", ") }

    if ($CoreOnly) {
        Add-Result "Optional pkgs" "SKIPPED" "-CoreOnly"
    } elseif ($missingOpt.Count -eq 0) {
        Add-Result "Optional pkgs" "OK" "pyhindsight (Hindsight), volatility3"
    } elseif (Confirm-Install ("optional packages: " + ($missingOpt -join ", "))) {
        $extras = @()
        if ($missingOpt -contains "pyhindsight") { $extras += "hindsight" }
        if ($missingOpt -contains "volatility3") { $extras += "memory" }
        & $VenvPy -m pip install --disable-pip-version-check -q -e ("$Repo[" + ($extras -join ",") + "]")
        $still = @($opt.Keys | Where-Object { -not (Test-Module $_) })
        if ($still.Count -eq 0) { Add-Result "Optional pkgs" "INSTALLED" ($missingOpt -join ", ") }
        else { Add-Result "Optional pkgs" "FAILED" ("still missing: " + ($still -join ", ")) }
    } else { Add-Result "Optional pkgs" "MISSING" ($missingOpt -join ", ") }
}

if (-not (Test-Path $VenvPy)) { Add-Result "Packages" "MISSING" "Needs .venv first." }

# 4. The Sleuth Kit -------------------------------------------------------------------------------
if ($CoreOnly) {
    Add-Result "Sleuth Kit" "SKIPPED" "-CoreOnly"
} else {
    $fls = Find-Fls
    if ($fls) {
        if (-not $CheckOnly) { Add-UserPath (Split-Path -Parent $fls) }
        elseif (($env:Path -split ";") -notcontains (Split-Path -Parent $fls)) { $env:Path += ";" + (Split-Path -Parent $fls) }
        Add-Result "Sleuth Kit" "OK" $fls
    } elseif (Confirm-Install "The Sleuth Kit (official Windows build) into $TskDir") {
        try {
            $url = $TskFallback; $digest = $null
            try {
                $rel = Invoke-RestMethod "https://api.github.com/repos/sleuthkit/sleuthkit/releases/latest" -UseBasicParsing
                $asset = $rel.assets | Where-Object { $_.name -match "-win32\.zip$" } | Select-Object -First 1
                if ($asset) { $url = $asset.browser_download_url; $digest = $asset.digest }
            } catch { Write-Host "  GitHub API not reachable; using $TskFallback" -ForegroundColor DarkGray }
            New-Item -ItemType Directory -Force -Path $TskDir | Out-Null
            $zip = Join-Path $env:TEMP (Split-Path -Leaf $url)
            & curl.exe -sSL -o $zip $url
            if ($LASTEXITCODE -ne 0) { throw "download failed: $url" }
            $sha = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
            if ($digest -and $digest -like "sha256:*" -and $digest.Substring(7).ToLower() -ne $sha) {
                Remove-Item $zip -Force
                throw "SHA-256 mismatch for $url (expected $digest, got $sha)"
            }
            Expand-Archive $zip $TskDir -Force
            Remove-Item $zip -Force
            $fls = Find-Fls
            if (-not $fls) { throw "fls.exe not found after unpacking" }
            Add-UserPath (Split-Path -Parent $fls)
            Add-Result "Sleuth Kit" "INSTALLED" ("{0} (sha256 {1})" -f $fls, $sha.Substring(0, 16))
        } catch {
            Add-Result "Sleuth Kit" "FAILED" $_.Exception.Message
        }
    } else {
        Add-Result "Sleuth Kit" "MISSING" "Optional: needed only for 'browserecon disk'."
    }
}

# 5. Final check ----------------------------------------------------------------------------------
$ready = $false
if (Test-Path $VenvPy) {
    Write-Host "`nbrowserecon deps:" -ForegroundColor White
    & $VenvPy -m browserecon deps
    $ready = ($LASTEXITCODE -eq 0)
    if ($RunTests -and $ready) {
        Write-Host "`nRunning tests..." -ForegroundColor White
        Push-Location $Repo
        & $VenvPy -m pytest -q
        if ($LASTEXITCODE -ne 0) { $ready = $false }
        Pop-Location
    }
}

$failed = @($Results | Where-Object { $_.Status -eq "FAILED" })
$missing = @($Results | Where-Object { $_.Status -eq "MISSING" })
Write-Host ""
if ($ready -and $failed.Count -eq 0) {
    if ($missing.Count) { Write-Host ("READY (core). Optional parts missing: " + (($missing | ForEach-Object Item) -join ", ")) -ForegroundColor Yellow }
    else { Write-Host "READY: BrowseRecon and all optional tools are installed." -ForegroundColor Green }
    Write-Host "Activate with:  .\.venv\Scripts\Activate.ps1   then run:  browserecon run-all --help"
    exit 0
}
Write-Host "NOT READY. Fix the items marked MISSING or FAILED above (or run without -CheckOnly)." -ForegroundColor Red
exit 1
