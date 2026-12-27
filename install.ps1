#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Builds, publishes and installs the ClaudeGuard Windows Service.

.DESCRIPTION
    Publishes the worker service (framework-dependent, win-x64) to the target
    install directory, registers it as a Windows Service with plain Automatic
    start, and configures failure-recovery actions so it restarts itself if it
    ever crashes. Protection does not depend on the service running at boot: the
    WFP blocks are persistent and stay in force across reboots and crashes; only
    permits need the service.

.PARAMETER InstallPath
    Directory the service binaries are published to.

.PARAMETER Configuration
    Build configuration to publish (Release by default).
#>
[CmdletBinding()]
param(
    [string]$InstallPath = "$env:ProgramFiles\ClaudeGuard",
    [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"
$ServiceName = "ClaudeGuard"
$DisplayName = "ClaudeGuard"
$Description = "[v0.1.0-dev] Per-application network constraint for Claude Desktop / Claude Code: blocks the configured apps with WFP unless a verified proxy path is permitted. Does not change DNS, IPv6 or firewall defaults and never kills processes."

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$CsProj = Join-Path $RepoRoot "src\ClaudeGuard\ClaudeGuard.csproj"
$TrayCsProj = Join-Path $RepoRoot "src\ClaudeGuard.Tray\ClaudeGuard.Tray.csproj"

if (-not (Test-Path $CsProj)) {
    throw "Could not find project file at '$CsProj'. Run this script from the repository root."
}

Write-Host "== ClaudeGuard installer ==" -ForegroundColor Cyan

# --- Refuse to install next to the upstream ClaudeVpnGuardian service ---
# The upstream service rewrites machine-wide DNS / IPv6 / firewall-profile settings. Two
# guardians fighting over the same machine would make both states unverifiable, so the
# old one has to be removed first with its own uninstall.ps1 (which restores what it changed).
$legacy = Get-Service -Name "ClaudeVpnGuardian" -ErrorAction SilentlyContinue
if ($legacy) {
    throw "The upstream 'ClaudeVpnGuardian' service is installed. Uninstall it first with its own uninstall.ps1 (it restores the DNS/IPv6/firewall settings it changed), then re-run this script."
}

# --- Stop / remove any existing installation so re-running this script is safe ---
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Existing service found - stopping and removing before reinstall..." -ForegroundColor Yellow
    if ($existing.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        $existing.WaitForStatus('Stopped', (New-TimeSpan -Seconds 30))
    }
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

# --- Publish ---
Write-Host "Publishing service to '$InstallPath' ($Configuration, win-x64, framework-dependent)..." -ForegroundColor Cyan
if (-not (Test-Path $InstallPath)) {
    New-Item -ItemType Directory -Path $InstallPath -Force | Out-Null
}

dotnet publish $CsProj -c $Configuration -r win-x64 --self-contained false -o $InstallPath
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed with exit code $LASTEXITCODE"
}

$ExePath = Join-Path $InstallPath "ClaudeGuard.exe"
if (-not (Test-Path $ExePath)) {
    throw "Publish succeeded but '$ExePath' was not found."
}

# --- Publish the Tray management console alongside the service ---
$TrayExePath = Join-Path $InstallPath "ClaudeGuard.Tray.exe"
if (Test-Path $TrayCsProj) {
    Write-Host "Publishing Tray app to '$InstallPath'..." -ForegroundColor Cyan

    # Stop any running Tray instance first so the publish doesn't fail with a file lock.
    Get-Process -Name "ClaudeGuard.Tray" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

    dotnet publish $TrayCsProj -c $Configuration -r win-x64 --self-contained false -o $InstallPath
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Tray app publish failed (exit code $LASTEXITCODE) - continuing with service-only install."
    } elseif (-not (Test-Path $TrayExePath)) {
        Write-Warning "Tray app publish succeeded but '$TrayExePath' was not found."
    } else {
        # Start at logon for every user who logs in, via the All Users Startup folder
        # (a plain shortcut - no registry Run-key trickery, easy for a user to remove
        # themselves by deleting the shortcut if they ever want to).
        $startupFolder = [Environment]::GetFolderPath("CommonStartup")
        $shortcutPath = Join-Path $startupFolder "ClaudeGuard Tray.lnk"
        try {
            $shell = New-Object -ComObject WScript.Shell
            $shortcut = $shell.CreateShortcut($shortcutPath)
            $shortcut.TargetPath = $TrayExePath
            $shortcut.Arguments = "--background"   # quiet at logon; opened by hand it shows its window
            $shortcut.WorkingDirectory = $InstallPath
            $shortcut.Description = "ClaudeGuard - tray management console"
            $shortcut.Save()
            Write-Host "Tray app will start automatically at logon (shortcut: $shortcutPath)" -ForegroundColor Green
        } catch {
            Write-Warning "Could not create Startup shortcut for the Tray app: $_"
        }
    }
} else {
    Write-Warning "Tray project not found at '$TrayCsProj' - installing the service only."
}

# --- Ensure ProgramData state directory exists, locked down to admins/SYSTEM only ---
# Contains DNS/IPv6 backups and the known-Claude-path list - not secret, but should not
# be world-writable (tampering could make restore land in a wrong/unsafe state).
$StateDir = Join-Path $env:ProgramData "ClaudeGuard"
New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $StateDir "logs") -Force | Out-Null

Write-Host "Locking down ACLs on '$StateDir' (Administrators + SYSTEM only)..." -ForegroundColor Cyan
icacls $StateDir /reset /t /c /q | Out-Null   # drop any entry added later (e.g. Explorer's "Continue")
# Grant first, then remove inheritance: SYSTEM and Administrators never lose access.
icacls $StateDir /grant "*S-1-5-18:(OI)(CI)F" | Out-Null          # NT AUTHORITY\SYSTEM
icacls $StateDir /grant "*S-1-5-32-544:(OI)(CI)F" | Out-Null      # BUILTIN\Administrators
icacls $StateDir /inheritance:r | Out-Null

# --- Register the service ---
Write-Host "Registering Windows Service '$ServiceName'..." -ForegroundColor Cyan
$binPath = "`"$ExePath`""
sc.exe create $ServiceName binPath= $binPath start= auto obj= LocalSystem DisplayName= "$DisplayName" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "sc.exe create failed with exit code $LASTEXITCODE"
}

sc.exe description $ServiceName "$Description" | Out-Null

# The service's own environment: a 4 MB gen0 GC budget (hex). The default budget follows
# the CPU cache size and let the service grow to ~31-96 MB; with this it stays ~19 MB.
# Keep in step with installer/ClaudeGuard.iss (a unit test checks).
$ServiceEnvironment = @("DOTNET_GCgen0size=400000")
New-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name Environment -PropertyType MultiString -Value $ServiceEnvironment -Force | Out-Null

# Restart on every failure (1st, 2nd, subsequent), 30s delay each time, reset failure
# count after 1 day healthy. failureflag=1 makes recovery actions apply even when the
# process exits with a non-zero code during a "clean" stop, not only on a hard crash.
sc.exe failure $ServiceName reset= 86400 actions= restart/30000/restart/30000/restart/30000 | Out-Null
sc.exe failureflag $ServiceName 1 | Out-Null

# --- Start it ---
Write-Host "Starting service..." -ForegroundColor Cyan
Start-Service -Name $ServiceName
Start-Sleep -Seconds 2

$svc = Get-Service -Name $ServiceName
Write-Host ""
Write-Host "Service '$ServiceName' status: $($svc.Status)" -ForegroundColor Green
Write-Host "Startup type:                 $($svc.StartType)"
Write-Host "Install path:                 $InstallPath"
Write-Host "Logs:                         $StateDir\logs"
Write-Host "State/backups:                $StateDir"

# --- Launch the Tray app now (in addition to it auto-starting at future logons) ---
if (Test-Path $TrayExePath) {
    Write-Host ""
    Write-Host "Starting Tray app..." -ForegroundColor Cyan
    try {
        # Launched as the invoking (non-elevated) user context where possible, not as
        # this elevated installer process, so its tray icon appears in the right
        # session; if that's not resolvable, it will still start at the next logon
        # via the Startup shortcut created above.
        Start-Process -FilePath $TrayExePath -WorkingDirectory $InstallPath | Out-Null
    } catch {
        Write-Warning "Could not start the Tray app now - it will start automatically at your next logon."
    }
}

Write-Host ""
Write-Host "Configure protection in appsettings.json, section 'Protection':" -ForegroundColor Yellow
Write-Host "  Discovery       Claude Desktop / Claude Code are found and protected automatically (default on)" -ForegroundColor Yellow
Write-Host "  ProtectedApps   extra full paths of executables to protect" -ForegroundColor Yellow
Write-Host "  Path.Source     Adapters (default: reads Clash Verge Rev / v2rayN) or Configured (TUN alias / proxy port lists)" -ForegroundColor Yellow
Write-Host "  Loopback.Mode   Strict (default) or Balanced (compatibility; see docs/loopback-policy.md)" -ForegroundColor Yellow
Write-Host "Check the real enforcement state any time with: ClaudeGuard.exe --status" -ForegroundColor Yellow
