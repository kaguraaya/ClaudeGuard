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

# v0.3.3 field report: on a real install the tray never appeared for a normal user and left no
# log, and double-clicking ClaudeGuard.exe started a second backend next to the service.
# The runner itself is elevated, so these run as a fresh standard account (Users only).
# Runs ClaudeGuard.exe with a time limit (a backend started by mistake would never exit):
# returns exit code (-1 if it had to be killed) and the output.
function Run-Bounded([string]$exe, [string[]]$arguments, $cred, [string]$dir) {
    $out = Join-Path $dir ("run-" + [guid]::NewGuid().ToString("N") + ".txt")
    $err = "$out.err"
    $params = @{ FilePath = $exe; PassThru = $true; WorkingDirectory = (Split-Path $exe); RedirectStandardOutput = $out; RedirectStandardError = $err; WindowStyle = "Hidden" }
    if ($arguments) { $params.ArgumentList = $arguments }
    # -UseNewEnvironment: the user's own environment (without it the process inherits the
    # runner's, so %LOCALAPPDATA% points into the runner's profile, as no real logon would).
    if ($cred) { $params.Credential = $cred; $params.LoadUserProfile = $true; $params.UseNewEnvironment = $true }
    $p = Start-Process @params
    $done = Wait-Until { $p.HasExited } 30
    if ($done -lt 0) { $p | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1 }
    $text = ((Get-Content $out -Raw -ErrorAction SilentlyContinue) + (Get-Content $err -Raw -ErrorAction SilentlyContinue))
    return [pscustomobject]@{ exit = $(if ($done -ge 0) { $p.ExitCode } else { -1 }); out = $text }
}

function Check-NormalUser {
    $user = "cg_trayuser"
    $password = "Tu" + (-join ((48..57) + (65..90) + (97..122) | Get-Random -Count 10 | ForEach-Object { [char]$_ })) + "!"
    net user $user /delete 2>$null | Out-Null
    net user $user $password /add | Out-Null
    $script:trayUser = $user
    $cred = [pscredential]::new("$env:COMPUTERNAME\$user", (ConvertTo-SecureString $password -AsPlainText -Force))
    $trayExe = Join-Path $AppDir "ClaudeGuard.Tray.exe"
    $guardExe = Join-Path $AppDir "ClaudeGuard.exe"
    $shared = Join-Path $Work "normal-user"
    New-Item -ItemType Directory -Path $shared -Force | Out-Null
    icacls $shared /grant "${user}:(OI)(CI)M" | Out-Null
    $svcPid = (Service-Info).pid

    # 1. First start, as from the Start menu or the installer's last page (no --background).
    $first = Start-Process $trayExe -Credential $cred -LoadUserProfile -UseNewEnvironment -PassThru -WorkingDirectory $AppDir
    $profileDir = $null
    $log = $null
    $ready = Wait-Until {
        $script:profileDir = (Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like "*\$user" } | Select-Object -First 1).LocalPath
        if (-not $script:profileDir) { return $false }
        $script:log = @(Get-ChildItem (Join-Path $script:profileDir "AppData\Local\ClaudeGuard\logs"), (Join-Path $env:ProgramData "ClaudeGuard\logs") -Filter "tray-*.log" -ErrorAction SilentlyContinue) | Select-Object -First 1
        $script:log -and ((Get-Content $script:log.FullName -Raw -ErrorAction SilentlyContinue) -match "Tray icon initialized")
    } 60
    $profileDir = $script:profileDir
    $log = $script:log
    $logText = if ($log) { Get-Content $log.FullName -Raw -ErrorAction SilentlyContinue } else { "" }
    $errorFile = if ($profileDir) { Join-Path $profileDir "AppData\Local\ClaudeGuard\tray-startup-error.txt" } else { "" }
    $script:results["normalUser.trayLog"] = $logText
    $script:results["normalUser.trayLogPath"] = $(if ($log) { $log.FullName })
    # Where the user's processes think their folders are, and every tray log on the disk.
    $script:results["normalUser.env"] = (Run-Bounded "$env:SystemRoot\System32\cmd.exe" @("/c", "echo LOCALAPPDATA=%LOCALAPPDATA% USERPROFILE=%USERPROFILE% TEMP=%TEMP%") $cred $shared).out
    $script:results["normalUser.trayLogsOnDisk"] = @(Get-ChildItem "C:\Users", (Join-Path $env:ProgramData "ClaudeGuard"), $AppDir -Recurse -Force -Filter "tray-*.log" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $script:results["normalUser.trayErrorsOnDisk"] = @(Get-ChildItem "C:\Users" -Recurse -Force -Filter "tray-startup-error.txt" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $script:results["normalUser.trayModules"] = $(try { @((Get-Process -Id $first.Id).Modules | ForEach-Object { $_.ModuleName }) -join "," } catch { "$_" })
    $script:results["normalUser.stateAcl"] = (icacls (Join-Path $env:ProgramData "ClaudeGuard")) -join " | "
    $script:results["normalUser.logsAcl"] = (icacls (Join-Path $env:ProgramData "ClaudeGuard\logs")) -join " | "
    # The service's folders must not be writable by a normal user (the installer restricts them).
    $testFile = Join-Path $env:ProgramData "ClaudeGuard\logs\user-write-test.txt"
    $probe = Run-Bounded "$env:SystemRoot\System32\cmd.exe" @("/c", "echo x> `"$testFile`"") $cred $shared
    $userWrote = Test-Path $testFile
    Remove-Item $testFile -ErrorAction SilentlyContinue
    Check "normal user: cannot write into the service's log folder" (-not $userWrote) @{ acl = $script:results["normalUser.logsAcl"]; probe = $probe }
    Check "normal user: the tray starts, logs to %LOCALAPPDATA% (the service log folder is admin-only) and initializes its icon" ($ready -ge 0 -and $log.FullName -like "$profileDir*") @{ profile = $profileDir; errorFile = (Test-Path $errorFile); exited = $first.HasExited }
    Start-Sleep -Seconds 5
    Check "normal user: the tray is still running after start-up" (-not $first.HasExited) @{ exitCode = $(if ($first.HasExited) { $first.ExitCode }) }
    Check "normal user: opened by hand, it shows its status window" ($logText -match "Startup\(OpenStatus\)") ""
    Check "normal user: no start-up error recorded" (-not (Test-Path $errorFile)) $(if (Test-Path $errorFile) { Get-Content $errorFile -Raw })
    $introFile = Join-Path $profileDir "AppData\Local\ClaudeGuard\tray-intro-shown"
    $logNow = if ($log) { Get-Content $log.FullName -Raw -ErrorAction SilentlyContinue } else { "" }
    Check "normal user: the one-time 'running, icon is here' notice was shown and recorded (not repeated at logon)" ((Test-Path $introFile) -and $logNow -match "Intro\(Balloon\)") ""
    Check "normal user: the icon is drawn at the system tray size" ($logNow -match "icon (16|20|24|32|40|48) px") ""

    # 2. Second start: exits at once and the first one shows its window.
    $second = Start-Process $trayExe -Credential $cred -LoadUserProfile -UseNewEnvironment -PassThru -WorkingDirectory $AppDir
    $gone = Wait-Until { $second.HasExited } 30
    $shown = Wait-Until { $log -and ((Get-Content $log.FullName -Raw -ErrorAction SilentlyContinue) -match "SecondStart\(OpenStatus\)") } 15
    Check "normal user: a second tray start exits (exit 0) and the running tray shows its window" ($gone -ge 0 -and $second.ExitCode -eq 0 -and $shown -ge 0 -and -not $first.HasExited) @{ exited = $gone; exitCode = $(if ($second.HasExited) { $second.ExitCode }); shown = $shown }

    # 3. ClaudeGuard.exe double-clicked by the normal user: no second backend, guidance instead.
    $r = Run-Bounded $guardExe @() $cred $shared
    Check "normal user: ClaudeGuard.exe started by hand explains itself and exits (2) without starting a backend" ($r.exit -eq 2 -and $r.out -match "background service") $r

    # 4. The same by an administrator, and --console (the developer backend) against the running service.
    $r = Run-Bounded $guardExe @() $null $shared
    Check "admin: ClaudeGuard.exe started by hand exits (2) without starting a backend" ($r.exit -eq 2 -and $r.out -match "background service") $r
    $r = Run-Bounded $guardExe @("--console") $null $shared
    Check "admin: a second backend (--console) is refused while the service runs" ($r.exit -eq 1 -and $r.out -match "Another instance") $r
    $svcLog = Get-ChildItem (Join-Path $env:ProgramData "ClaudeGuard\logs") -Filter "guardian-*.log" | ForEach-Object { Get-Content $_.FullName -Raw }
    Check "the service is untouched: same process, no permit removed by another instance" ((Service-Info).pid -eq $svcPid -and -not (($svcLog -join "`n") -match "not created by this instance")) @{ pid = (Service-Info).pid; was = $svcPid }

    Get-Process ClaudeGuard.Tray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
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
    Check "installer: the logon shortcut starts the tray quietly (--background)" ((New-Object -ComObject WScript.Shell).CreateShortcut($Shortcut).Arguments -eq "--background")
    Check-NormalUser

    # Explorer's "Continue" button on the state folder adds the user to its ACL (seen in the
    # field): a reinstall must restore SYSTEM + Administrators only.
    $stateDir = Join-Path $env:ProgramData "ClaudeGuard"
    icacls $stateDir /grant "*S-1-5-32-545:(OI)(CI)M" | Out-Null   # BUILTIN\Users
    $oldPid = (Service-Info).pid
    Remove-Item $StatusFile -ErrorAction SilentlyContinue   # the upgraded service must write a fresh one
    $p = Start-Process $setup -ArgumentList "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/LOG=`"$(Join-Path $Logs 'setup-upgrade.log')`"" -Wait -PassThru
    Check "upgrade: exit code 0" ($p.ExitCode -eq 0) $p.ExitCode
    Check-Installed "upgrade"
    Check "upgrade: old service process has exited" (-not (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) $oldPid
    Check "upgrade: service process replaced" ((Service-Info).pid -ne $oldPid) @{ old = $oldPid; new = (Service-Info).pid }
    $acl = (Get-Acl $stateDir).Access + (Get-Acl (Join-Path $stateDir "logs")).Access
    $others = @($acl | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin "S-1-5-18", "S-1-5-32-544" })
    Check "upgrade: the state folder is back to SYSTEM + Administrators only (an added Users entry is removed)" ($others.Count -eq 0) @($others | ForEach-Object { "$($_.IdentityReference) $($_.FileSystemRights)" })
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
    if ($script:trayUser) {
        net user $script:trayUser /delete 2>$null | Out-Null
        Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like "*\$($script:trayUser)" } | Remove-CimInstance -ErrorAction SilentlyContinue
    }
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
        if (Test-Path (Join-Path $AppDir "ClaudeGuard.exe")) { & (Join-Path $AppDir "ClaudeGuard.exe") --uninstall-wfp | Out-Null }
        sc.exe delete $ServiceName | Out-Null
    }
    Write-Results $OutFile
}

Throw-IfFailed
