#Requires -RunAsAdministrator
<#
.SYNOPSIS
    CI only: builds ClaudeGuardSetup.exe and checks the real install / upgrade / uninstall
    flows on a disposable runner, then the same for install.ps1 / uninstall.ps1.

.DESCRIPTION
    For each route:
      - the service is registered (Automatic, LocalSystem, recovery actions) and running;
      - with the shipped default configuration (no protected apps) the service reports
        Blocked with nothing to enforce, and owns no WFP filter;
      - upgrade (installer run again over itself) leaves exactly one running service;
      - uninstall removes the service, the program files, the Startup shortcut and every
        ClaudeGuard WFP object (provider, sublayer, filters; checked with netsh);
      - DNS servers, IPv6 bindings, firewall profiles, firewall rule count and NRPT rules
        are identical before install and after uninstall.
    Writes TestResults/installer-lifecycle.json; throws if any check fails.
#>
[CmdletBinding()]
param(
    [string]$OutFile = "TestResults/installer-lifecycle.json"
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot/common.ps1"
$ServiceName = "ClaudeGuard"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Work = Join-Path $env:RUNNER_TEMP "cg-installer"
$AppDir = Join-Path $env:ProgramFiles "ClaudeGuard"
$StatusFile = Join-Path $env:ProgramData "ClaudeGuard\protection-status.json"
$Shortcut = Join-Path ([Environment]::GetFolderPath("CommonStartup")) "ClaudeGuard Tray.lnk"
$Logs = Split-Path $OutFile

function Read-Status { try { Get-Content $StatusFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { $null } }

function Service-Info {
    $s = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
    if (-not $s) { return $null }
    $failure = (sc.exe qfailure $ServiceName) -join " "
    return [ordered]@{ state = $s.State; startMode = $s.StartMode; account = $s.StartName; path = $s.PathName; pid = $s.ProcessId; recoveryRestart = ($failure -match "RESTART") }
}

function Check-Installed([string]$route) {
    $info = Service-Info
    $script:results["$route.service"] = $info
    Check "${route}: service registered" ($null -ne $info)
    if (-not $info) { return }
    Check "${route}: service running" ($info.state -eq "Running") $info
    Check "${route}: automatic start as LocalSystem" ($info.startMode -eq "Auto" -and $info.account -eq "LocalSystem") $info
    Check "${route}: recovery restarts the service" $info.recoveryRestart $info
    Check "${route}: program files present" (Test-Path (Join-Path $AppDir "ClaudeGuard.exe"))
    $ready = Wait-Until { $s = Read-Status; $s -and $s.state -eq "Blocked" -and $s.enforcement.allAppsBlocked } 30
    $script:results["$route.status"] = Read-Status
    Check "${route}: default config (discovery on, no Claude on the runner) reports Blocked with nothing to enforce" ($ready -ge 0) (Read-Status)
    Check "${route}: service runs with the 4 MB gen0 GC budget" ((Read-Status).runtime.gen0SizeSetting -eq "400000") (Read-Status).runtime
    & (Join-Path $AppDir "ClaudeGuard.exe") --status | Out-Null
    Check "${route}: --status exit 0" ($LASTEXITCODE -eq 0) $LASTEXITCODE
    $w = ClaudeGuard-WfpObjects $Work
    $script:results["$route.wfp"] = $w
    Check "${route}: no filters with no protected apps" ($w.filterKeys.Count -eq 0) $w
    # Keep the service's own log and the SCM's view of it, for any failure above.
    $svcLogs = Join-Path $env:ProgramData "ClaudeGuard\logs"
    if (Test-Path $svcLogs) { Copy-Item $svcLogs (Join-Path $Logs "service-logs-$route") -Recurse -Force }
    $script:results["$route.scmEvents"] = @(Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "Service Control Manager"; StartTime = (Get-Date).AddMinutes(-5) } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match "ClaudeGuard" } | ForEach-Object { "$($_.TimeCreated.ToString('HH:mm:ss.fff')) $($_.Id) $($_.Message)" })
}

function Check-Removed([string]$route, $before) {
    Check "${route}: service removed" ($null -eq (Service-Info))
    Check "${route}: program files removed" (-not (Test-Path (Join-Path $AppDir "ClaudeGuard.exe")))
    Check "${route}: Startup shortcut removed" (-not (Test-Path $Shortcut))
    Check "${route}: no ClaudeGuard.exe process left" ($null -eq (Get-Process ClaudeGuard -ErrorAction SilentlyContinue))
    $w = ClaudeGuard-WfpObjects $Work
    $script:results["$route.wfpAfterUninstall"] = $w
    Check "${route}: no WFP object of ClaudeGuard left (netsh)" ($w.filterXmlHits.Count -eq 0 -and $w.stateProviderHits -eq 0 -and $w.stateSublayerHits -eq 0) $w
    $after = Global-Settings
    Check "${route}: global settings unchanged" (Same-Settings $after $before) @{ before = $before; after = $after }
}

try {
    Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $Work, $Logs -Force | Out-Null
    # Absolute: the uninstaller re-runs itself from %TEMP%, where a relative /LOG path fails.
    $Logs = (Resolve-Path $Logs).Path

    # --- Build the installer -----------------------------------------------------------
    & (Join-Path $Root "installer\build-installer.ps1")
    $setup = Join-Path $Root "installer\Output\ClaudeGuardSetup.exe"
    Check "installer built" (Test-Path $setup)
    $results.setupSizeMB = [math]::Round((Get-Item $setup).Length / 1MB, 1)

    # --- Installer: install, upgrade, uninstall ----------------------------------------
    $before = Global-Settings
    Remove-Item $StatusFile -ErrorAction SilentlyContinue
    $p = Start-Process $setup -ArgumentList "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/LOG=`"$(Join-Path $Logs 'setup-install.log')`"" -Wait -PassThru
    Check "installer: exit code 0" ($p.ExitCode -eq 0) $p.ExitCode
    Check-Installed "installer"
    Check "installer: Startup shortcut created" (Test-Path $Shortcut)
    $during = Global-Settings
    Check "installer: global settings unchanged while installed" (Same-Settings $during $before) @{ before = $before; during = $during }

    $oldPid = (Service-Info).pid
    Remove-Item $StatusFile -ErrorAction SilentlyContinue   # the upgraded service must write a fresh one
    $p = Start-Process $setup -ArgumentList "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/LOG=`"$(Join-Path $Logs 'setup-upgrade.log')`"" -Wait -PassThru
    Check "upgrade: exit code 0" ($p.ExitCode -eq 0) $p.ExitCode
    Check-Installed "upgrade"
    Check "upgrade: old service process has exited" (-not (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) $oldPid
    Check "upgrade: service process replaced" ((Service-Info).pid -ne $oldPid) @{ old = $oldPid; new = (Service-Info).pid }
    Check "upgrade: exactly one ClaudeGuard service" (@(Get-CimInstance Win32_Service | Where-Object { $_.Name -like "ClaudeGuard*" }).Count -eq 1)

    $uninstaller = Join-Path $AppDir "unins000.exe"
    Check "uninstaller present" (Test-Path $uninstaller)
    $p = Start-Process $uninstaller -ArgumentList "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/LOG=`"$(Join-Path $Logs 'setup-uninstall.log')`"" -Wait -PassThru
    Check "uninstall: exit code 0" ($p.ExitCode -eq 0) $p.ExitCode
    # The uninstaller finishes in a copy of itself; wait until it has really removed everything.
    $done = Wait-Until { -not (Service-Info) -and -not (Test-Path (Join-Path $AppDir "ClaudeGuard.exe")) } 120
    $results.uninstallSettledMs = $done
    Check-Removed "installer" $before

    # --- Scripts: install.ps1 / uninstall.ps1 -------------------------------------------
    $before = Global-Settings
    Remove-Item $StatusFile -ErrorAction SilentlyContinue
    & (Join-Path $Root "install.ps1") *> (Join-Path $Logs "install-ps1.log")
    Check-Installed "install.ps1"
    & (Join-Path $Root "uninstall.ps1") -Purge *> (Join-Path $Logs "uninstall-ps1.log")
    Check-Removed "uninstall.ps1" $before
}
catch {
    $failures.Add("script error: $_ at $($_.InvocationInfo.PositionMessage)")
    Write-Host "ERROR: $_"
}
finally {
    Get-Process ClaudeGuard.Tray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
        if (Test-Path (Join-Path $AppDir "ClaudeGuard.exe")) { & (Join-Path $AppDir "ClaudeGuard.exe") --uninstall-wfp | Out-Null }
        sc.exe delete $ServiceName | Out-Null
    }
    Write-Results $OutFile
}

Throw-IfFailed
