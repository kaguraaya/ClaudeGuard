#Requires -Version 5.1
<#
.SYNOPSIS
    Builds ClaudeGuardSetup.exe - the one-click installer for the service + Tray app.

.DESCRIPTION
    1. dotnet publish's both projects (Release, win-x64, framework-dependent) into
       .\staging - a shared folder, since the service and Tray app are designed to be
       co-located (see GuardianLocator.FindExecutablePath in the Tray project).
    2. Invokes the Inno Setup compiler (ISCC.exe) against ClaudeGuard.iss to
       produce Output\ClaudeGuardSetup.exe.

    Requires the .NET 10 SDK and Inno Setup 6 (https://jrsoftware.org/isinfo.php, or
    `winget install JRSoftware.InnoSetup`) to be installed on the BUILD machine only -
    end users running the resulting installer need just the .NET 10 runtime.

.PARAMETER Configuration
    Build configuration to publish (Release by default).
#>
[CmdletBinding()]
param(
    [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"

$InstallerDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $InstallerDir
$StagingDir = Join-Path $InstallerDir "staging"
$ServiceCsProj = Join-Path $RepoRoot "src\ClaudeGuard\ClaudeGuard.csproj"
$TrayCsProj = Join-Path $RepoRoot "src\ClaudeGuard.Tray\ClaudeGuard.Tray.csproj"
$IssScript = Join-Path $InstallerDir "ClaudeGuard.iss"

Write-Host "== Building ClaudeGuard installer ==" -ForegroundColor Cyan

# --- Clean and re-publish the staging folder ---
if (Test-Path $StagingDir) {
    Remove-Item -Recurse -Force $StagingDir
}
New-Item -ItemType Directory -Path $StagingDir -Force | Out-Null

Write-Host "Publishing service ($Configuration, win-x64, framework-dependent)..." -ForegroundColor Cyan
dotnet publish $ServiceCsProj -c $Configuration -r win-x64 --self-contained false -o $StagingDir
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish (service) failed with exit code $LASTEXITCODE"
}

Write-Host "Publishing Tray app ($Configuration, win-x64, framework-dependent)..." -ForegroundColor Cyan
dotnet publish $TrayCsProj -c $Configuration -r win-x64 --self-contained false -o $StagingDir
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish (Tray) failed with exit code $LASTEXITCODE"
}

foreach ($required in @("ClaudeGuard.exe", "ClaudeGuard.Tray.exe", "appsettings.json")) {
    $path = Join-Path $StagingDir $required
    if (-not (Test-Path $path)) {
        throw "Expected published file not found: $path"
    }
}

# --- Locate ISCC.exe (Inno Setup compiler) ---
$isccCandidates = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
)
$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $iscc) {
    $onPath = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
    if ($onPath) { $iscc = $onPath.Source }
}

if (-not $iscc) {
    throw "Could not find ISCC.exe (Inno Setup compiler). Install it with 'winget install JRSoftware.InnoSetup' or from https://jrsoftware.org/isinfo.php, then re-run this script."
}

# Used by the installer (upgrade) and the uninstaller: stop the service and wait until its
# process has really exited. A new instance started while the old one is still shutting
# down exits at once (single-instance mutex), so a fixed sleep is not enough.
$stopAndWait = @'
$s = Get-Service ClaudeGuard -ErrorAction SilentlyContinue
if ($s) {
    $p = (Get-CimInstance Win32_Service -Filter "Name='ClaudeGuard'").ProcessId
    Stop-Service ClaudeGuard -Force -ErrorAction SilentlyContinue
    try { $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60)) } catch { }
    if ($p) { Wait-Process -Id $p -Timeout 60 -ErrorAction SilentlyContinue }
}
'@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($stopAndWait))

# One source of truth for the version: Directory.Build.props (VersionPrefix / VersionSuffix).
[xml]$props = Get-Content (Join-Path $RepoRoot "Directory.Build.props") -Raw
$prefix = ($props.Project.PropertyGroup | ForEach-Object { $_.VersionPrefix } | Where-Object { $_ } | Select-Object -First 1)
$suffix = ($props.Project.PropertyGroup | ForEach-Object { $_.VersionSuffix } | Where-Object { $_ } | Select-Object -First 1)
if (-not ($prefix -match '^\d+\.\d+\.\d+$')) { throw "VersionPrefix '$prefix' in Directory.Build.props is not MAJOR.MINOR.PATCH" }
$version = if ($suffix) { "$prefix-$suffix" } else { $prefix }
Write-Host "Version $version" -ForegroundColor Cyan

Write-Host "Compiling installer with $iscc..." -ForegroundColor Cyan
& $iscc "/DStopAndWait=-NoProfile -NonInteractive -EncodedCommand $encoded" "/DAppVersion=$version" "/DAppNumericVersion=$prefix.0" $IssScript
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed with exit code $LASTEXITCODE"
}

$OutputExe = Join-Path $InstallerDir "Output\ClaudeGuardSetup.exe"
Write-Host ""
Write-Host "Installer built: $OutputExe" -ForegroundColor Green
