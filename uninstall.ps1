#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Stops and removes the ClaudeGuard Windows Service and restores normal
    networking (DNS, IPv6, firewall) so the machine is never left in a locked-down
    state after the guardian itself is gone.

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

# --- Restore DNS from the guardian's own backup file, if present ---
$dnsBackupPath = Join-Path $StateDir "dns-backup.json"
if (Test-Path $dnsBackupPath) {
    Write-Host "Restoring DNS configuration from backup..." -ForegroundColor Cyan
    try {
        $dnsState = Get-Content $dnsBackupPath -Raw | ConvertFrom-Json
        foreach ($adapter in $dnsState.Adapters) {
            if ($adapter.WasDhcp -or -not $adapter.DnsServers -or $adapter.DnsServers.Count -eq 0) {
                netsh interface ipv4 set dnsservers name="$($adapter.InterfaceName)" source=dhcp | Out-Null
            } else {
                netsh interface ipv4 set dnsservers name="$($adapter.InterfaceName)" source=static address=$($adapter.DnsServers[0]) register=none validate=no | Out-Null
                for ($i = 1; $i -lt $adapter.DnsServers.Count; $i++) {
                    netsh interface ipv4 add dnsservers name="$($adapter.InterfaceName)" address=$($adapter.DnsServers[$i]) index=($i + 1) validate=no | Out-Null
                }
            }
            Write-Host "  Restored DNS on '$($adapter.InterfaceName)'"
        }
    } catch {
        Write-Warning "Could not fully parse/restore DNS backup: $_"
    }
} else {
    Write-Host "No DNS backup file found - falling back to DHCP on all non-loopback adapters." -ForegroundColor Yellow
    Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
        netsh interface ipv4 set dnsservers name="$($_.Name)" source=dhcp | Out-Null
    }
}
ipconfig /flushdns | Out-Null

# --- Restore IPv6 bindings from backup, if present ---
$ipv6BackupPath = Join-Path $StateDir "ipv6-backup.json"
if (Test-Path $ipv6BackupPath) {
    Write-Host "Restoring IPv6 bindings from backup..." -ForegroundColor Cyan
    try {
        $ipv6State = Get-Content $ipv6BackupPath -Raw | ConvertFrom-Json
        foreach ($adapter in $ipv6State.Adapters) {
            if ($adapter.WasEnabled) {
                Enable-NetAdapterBinding -Name "$($adapter.InterfaceName)" -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
                Write-Host "  Re-enabled IPv6 on '$($adapter.InterfaceName)'"
            }
        }
    } catch {
        Write-Warning "Could not fully parse/restore IPv6 backup: $_"
    }
} else {
    Write-Host "No IPv6 backup file found - re-enabling IPv6 on all adapters as a safe default." -ForegroundColor Yellow
    Get-NetAdapter | ForEach-Object {
        Enable-NetAdapterBinding -Name $_.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
    }
}

# --- Restore firewall profile DefaultOutboundAction from backup, if present ---
$firewallBackupPath = Join-Path $StateDir "firewall-backup.json"
if (Test-Path $firewallBackupPath) {
    Write-Host "Restoring firewall profile default outbound actions from backup..." -ForegroundColor Cyan
    try {
        $fwState = Get-Content $firewallBackupPath -Raw | ConvertFrom-Json
        if ($fwState.LockedDown) {
            foreach ($profileName in @("Domain", "Private", "Public")) {
                $original = $fwState.OriginalDefaultOutboundActionByProfile.$profileName
                if (-not $original) { $original = "NotConfigured" }
                Set-NetFirewallProfile -Profile $profileName -DefaultOutboundAction $original -ErrorAction SilentlyContinue
                Write-Host "  Restored '$profileName' profile DefaultOutboundAction to '$original'"
            }
        }
    } catch {
        Write-Warning "Could not fully parse/restore firewall profile backup: $_"
        Write-Host "Falling back to NotConfigured (Windows default) on all profiles." -ForegroundColor Yellow
        Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction NotConfigured -ErrorAction SilentlyContinue
    }
} else {
    # No backup - if a prior run left DefaultOutboundAction=Block engaged for any
    # reason, NotConfigured (the Windows default, effectively Allow) is the safe
    # fallback to restore actual connectivity.
    $currentActions = Get-NetFirewallProfile -Profile Domain,Private,Public -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty DefaultOutboundAction -ErrorAction SilentlyContinue
    if ($currentActions -contains "Block") {
        Write-Host "No firewall backup file found but a profile default is set to Block - restoring to NotConfigured." -ForegroundColor Yellow
        Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction NotConfigured -ErrorAction SilentlyContinue
    }
}

# --- Remove firewall rules created by the guardian (VPN allow-list + app-block rules) ---
Write-Host "Removing ClaudeGuard firewall rules..." -ForegroundColor Cyan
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
Write-Host "ClaudeGuard has been uninstalled and normal networking has been restored." -ForegroundColor Green
