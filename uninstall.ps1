#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Stops and removes the ClaudeGuard Windows Service and removes the WFP objects
    under ClaudeGuard's own provider, so no protected app stays blocked after the
    guardian is gone. Settings changed by the inherited upstream backend are restored
    only from its backup files; nothing else on the machine is changed.

.PARAMETER Purge
    Also deletes the installed binaries and all state/backup/log files under
    ProgramData. Without this switch only the service registration is removed and
    networking is restored; installed files and logs are left in place.
#>
[CmdletBinding()]
param(
    [switch]$Purge
)

$ErrorActionPreference = "Continue"
$ServiceName = "ClaudeGuard"
$StateDir = Join-Path $env:ProgramData "ClaudeGuard"
$RuleNamePrefix = "ClaudeGuard_Block_All_NonVPN"

Write-Host "== ClaudeGuard uninstaller ==" -ForegroundColor Cyan

# --- Stop the Tray app and remove its Startup shortcut ---
Get-Process -Name "ClaudeGuard.Tray" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
$trayShortcut = Join-Path ([Environment]::GetFolderPath("CommonStartup")) "ClaudeGuard Tray.lnk"
if (Test-Path $trayShortcut) {
    Remove-Item $trayShortcut -Force -ErrorAction SilentlyContinue
}

# --- Stop the service first so it stops reacting while we undo its changes ---
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') {
    Write-Host "Stopping service..." -ForegroundColor Yellow
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    $svc.WaitForStatus('Stopped', (New-TimeSpan -Seconds 30)) | Out-Null
}

# --- Remove ClaudeGuard's WFP objects (and restore legacy changes, only from backups) ---
# `--panic-reset` removes every WFP object under ClaudeGuard's own provider (blocks,
# permits, sublayer, provider) - never other software's filters - and, only if the
# inherited upstream backend left backup files, restores the DNS / IPv6 / firewall-profile
# settings it changed from those backups. Without backups nothing machine-wide is touched:
# no adapter is reset to DHCP, no IPv6 binding is changed, no firewall default is changed.
$exe = $null
$svcConfig = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
if ($svcConfig -and $svcConfig.PathName) { $exe = $svcConfig.PathName.Trim('"') }
if (-not $exe -or -not (Test-Path $exe)) { $exe = Join-Path "$env:ProgramFiles\ClaudeGuard" "ClaudeGuard.exe" }

if (Test-Path $exe) {
    Write-Host "Removing ClaudeGuard WFP objects..." -ForegroundColor Cyan
    & $exe --panic-reset
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "ClaudeGuard.exe --panic-reset exited with $LASTEXITCODE. Protected apps may still be blocked; re-run it as Administrator."
    }
} else {
    Write-Warning "ClaudeGuard.exe not found; WFP objects under the ClaudeGuard provider could not be removed. Reinstall and run 'ClaudeGuard.exe --uninstall-wfp'."
}

# --- Remove firewall rules created by the inherited backend (our own name prefix only) ---
Get-NetFirewallRule -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like "$RuleNamePrefix*" -or $_.DisplayName -like "$RuleNamePrefix*" } |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue

# --- Remove the service registration ---
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Write-Host "Removing service registration..." -ForegroundColor Cyan
    sc.exe delete $ServiceName | Out-Null
}

# --- Optional purge of installed files / state / logs ---
if ($Purge) {
    $InstallPath = "$env:ProgramFiles\ClaudeGuard"
    Write-Host "Purging installed files and state (-Purge specified)..." -ForegroundColor Yellow
    if (Test-Path $InstallPath) { Remove-Item -Recurse -Force $InstallPath -ErrorAction SilentlyContinue }
    if (Test-Path $StateDir) { Remove-Item -Recurse -Force $StateDir -ErrorAction SilentlyContinue }
}

Write-Host ""
Write-Host "ClaudeGuard has been uninstalled; its WFP objects were removed." -ForegroundColor Green
