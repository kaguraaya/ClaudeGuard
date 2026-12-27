#Requires -RunAsAdministrator
<#
.SYNOPSIS
    CI only: installs the real ClaudeGuard service on a disposable runner and checks its
    lifecycle and idle overhead. The test probe is the protected app; a copy of the probe
    plays the proxy core that owns the verified loopback port.

.DESCRIPTION
    Checks, in order:
      1. Machine-wide settings (DNS servers, IPv6 bindings, firewall profile defaults)
         are identical before install, while running, and after uninstall.
      2. Start: lock first, then the verified path is permitted (times measured).
      3. Enforcement: proxy port reachable, other local port and external host blocked.
      4. Idle overhead over 60 s after a 20 s warm-up, production settings: CPU, private
         memory, handles, threads, context switches (wakeups), sockets owned by the service.
      5. Service crash (killed): permits vanish at once, blocks stay; the SCM restarts it.
      6. Proxy core exits: permit revoked by the exit event (time measured); core back:
         re-granted by the watchdog (10 s from here on).
      7. Service stop: blocks stay. Uninstall (--panic-reset): every ClaudeGuard WFP
         object is gone and the app is unblocked.
      8. Shipped defaults (Adapters + discovery, no proxy client, no Claude installed):
         reinstall with the appsettings.json as published, measure idle overhead again,
         check it owns no sockets, then uninstall.
    Steps 2-7 use Source = "Configured" (the probe copy is no real proxy core).
    Writes TestResults/service-lifecycle.json; throws if any check fails.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$ProbeDir,
    [string]$OutFile = "TestResults/service-lifecycle.json",
    [int]$IdleSeconds = 60
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot/common.ps1"
$ServiceName = "ClaudeGuard"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Work = Join-Path $env:RUNNER_TEMP "cg-lifecycle"
$Install = Join-Path $Work "service"
$StatusFile = Join-Path $env:ProgramData "ClaudeGuard\protection-status.json"

$listeners = [System.Collections.Generic.List[System.Diagnostics.Process]]::new()

function Probe([string]$ip, [int]$port, [int]$timeoutMs = 2000) {
    $line = & $script:Probe tcp $ip $port $timeoutMs | Select-Object -Last 1
    return $line | ConvertFrom-Json
}

function Start-Listener([string]$exe, [int]$port = 0) {
    $psi = [System.Diagnostics.ProcessStartInfo]::new($exe)
    $psi.ArgumentList.Add("listen"); $psi.ArgumentList.Add("127.0.0.1"); $psi.ArgumentList.Add("$port")
    $psi.RedirectStandardOutput = $true
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    $info = $p.StandardOutput.ReadLine() | ConvertFrom-Json
    $script:listeners.Add($p)
    return [pscustomobject]@{ Process = $p; Port = [int]$info.port }
}

function Read-Status {
    try { return Get-Content $StatusFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { return $null }
}

function Service-Pid { (Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").ProcessId }

# Per-thread cumulative context-switch counters (thread id -> count).
function Context-Switches([int]$procId) {
    $map = @{}
    Get-CimInstance Win32_PerfRawData_PerfProc_Thread -Filter "IDProcess=$procId" | ForEach-Object { $map[[int]$_.IDThread] = [long]$_.ContextSwitchesPersec }
    return $map
}

# Switches in the window: delta for threads alive at both samples, full count for new
# threads. Threads that exited during the window are missed (slight undercount).
function Switch-Delta($a, $b) {
    $sum = 0L
    foreach ($id in $b.Keys) { $sum += $(if ($a.ContainsKey($id)) { $b[$id] - $a[$id] } else { $b[$id] }) }
    return $sum
}

function Measure-Idle([string]$setup) {
    Start-Sleep -Seconds 20   # let start-up work (JIT, first refreshes) settle
    $svcPid = Service-Pid
    $p = Get-Process -Id $svcPid
    $cpu0 = $p.TotalProcessorTime; $cs0 = Context-Switches $svcPid; $t0 = [DateTime]::UtcNow
    Start-Sleep -Seconds $IdleSeconds
    $p.Refresh()
    $elapsed = ([DateTime]::UtcNow - $t0).TotalSeconds
    $cs1 = Context-Switches $svcPid
    return [ordered]@{
        setup = $setup
        seconds = [math]::Round($elapsed, 1)
        warmupSeconds = 20
        watchdogSeconds = 60
        loopback = "Strict, nothing allowed (no periodic work)"
        cpuPercentOfOneCore = [math]::Round(($p.TotalProcessorTime - $cpu0).TotalSeconds / $elapsed * 100, 4)
        # The roadmap target (<= 0.1 %) is whole-machine CPU: per-core figure / logical CPUs.
        logicalCpus = [Environment]::ProcessorCount
        cpuPercentWholeMachine = [math]::Round(($p.TotalProcessorTime - $cpu0).TotalSeconds / $elapsed * 100 / [Environment]::ProcessorCount, 4)
        cpuMs = [math]::Round(($p.TotalProcessorTime - $cpu0).TotalMilliseconds, 1)
        # Private working set (the roadmap's memory target) and private bytes are different counters.
        privateWorkingSetMB = [math]::Round(((Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -Filter "IDProcess=$svcPid").WorkingSetPrivate) / 1MB, 1)
        privateMemoryMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 1)
        workingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 1)
        handles = $p.HandleCount
        threads = $p.Threads.Count
        contextSwitchesPerSecond = [math]::Round((Switch-Delta $cs0 $cs1) / $elapsed, 2)
        tcpConnections = (Get-NetTCPConnection -OwningProcess $svcPid -ErrorAction SilentlyContinue | Measure-Object).Count
        udpEndpoints = (Get-NetUDPEndpoint -OwningProcess $svcPid -ErrorAction SilentlyContinue | Measure-Object).Count
    }
}

try {
    # --- Prepare ---------------------------------------------------------------------
    Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $Work | Out-Null
    Copy-Item $ProbeDir (Join-Path $Work "app") -Recurse
    Copy-Item $ProbeDir (Join-Path $Work "core") -Recurse
    $script:Probe = Join-Path $Work "app\ClaudeGuard.TestProbe.exe"
    $Core = Join-Path $Work "core\ClaudeGuard.TestProbe.exe"

    dotnet publish (Join-Path $Root "src\ClaudeGuard\ClaudeGuard.csproj") -c Release -r win-x64 --self-contained false -o $Install -v q
    if ($LASTEXITCODE -ne 0) { throw "publish failed" }
    $Exe = Join-Path $Install "ClaudeGuard.exe"

    $proxy = Start-Listener $Core
    $other = Start-Listener $Core
    $externalBefore = Probe "1.1.1.1" 443 3000
    $results.externalReachableBeforeInstall = $externalBefore.ok
    Check "probe reaches proxy port before install" (Probe "127.0.0.1" $proxy.Port).ok

    $shipped = Get-Content (Join-Path $Install "appsettings.json") -Raw
    $settings = $shipped | ConvertFrom-Json
    $results.shippedDefaults = [ordered]@{ pathSource = $settings.Protection.Path.Source; discovery = $settings.Protection.Discovery.Enabled; evidenceTtlSeconds = $settings.Protection.Path.EvidenceTtlSeconds }
    $settings.Protection.Path.Source = "Configured"   # the probe copy below plays the core: lab lists
    $settings.Protection.ProtectedApps = @($script:Probe)
    $settings.Protection.Path.LoopbackProxyPorts = @($proxy.Port)
    $settings.Protection.Path.ProxyCoreExecutables = @($Core)
    $settings.Protection.StabilityWindowMs = 500
    $settings.Protection.WatchdogSeconds = 60   # production default for the idle measurement
    $settings | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $Install "appsettings.json") -Encoding utf8

    $before = Global-Settings
    Remove-Item $StatusFile -ErrorAction SilentlyContinue

    # --- Install + start ---------------------------------------------------------------
    sc.exe create $ServiceName binPath= "`"$Exe`"" start= demand obj= LocalSystem | Out-Null
    sc.exe failure $ServiceName reset= 0 actions= restart/1000/restart/1000/restart/1000 | Out-Null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Start-Service $ServiceName
    $toBlocked = Wait-Until { $s = Read-Status; $s -and $s.enforcement -and $s.enforcement.allAppsBlocked } 30
    $toPermitted = Wait-Until { $s = Read-Status; $s -and $s.state -eq "PathPermitted" } 30
    $results.startToLockedMs = if ($toBlocked -ge 0) { $toBlocked } else { $null }
    $results.startToPermittedMs = if ($toPermitted -ge 0) { [int]$sw.ElapsedMilliseconds } else { $null }
    $results.statusAfterStart = Read-Status
    Check "service locks after start" ($toBlocked -ge 0)
    Check "verified path permitted after start" ($toPermitted -ge 0)

    # --- Enforcement -------------------------------------------------------------------
    Check "protected app reaches the verified proxy port" (Probe "127.0.0.1" $proxy.Port).ok
    $o = Probe "127.0.0.1" $other.Port
    Check "protected app blocked from another local port (Strict)" (-not $o.ok) $o
    if ($externalBefore.ok) {
        $e = Probe "1.1.1.1" 443 3000
        Check "protected app blocked from external host" (-not $e.ok) $e
    }
    & $Exe --status | Out-Null
    Check "--status reports all apps blocked (exit 0)" ($LASTEXITCODE -eq 0) $LASTEXITCODE
    $live = (& $Exe --control status) -join "`n"
    $liveOk = $LASTEXITCODE -eq 0
    $liveState = if ($liveOk) { ($live | ConvertFrom-Json).status.state } else { $null }
    $results.controlStatusState = $liveState
    Check "control pipe: live status from the service (pipe server checked against the SCM's PID)" ($liveOk -and $liveState -eq "PathPermitted") $live
    & $Exe --control recheck | Out-Null
    Check "control pipe: early re-check accepted" ($LASTEXITCODE -eq 0) $LASTEXITCODE
    Check "status: no block cause while permitted" ((Read-Status).blockCause -eq "") (Read-Status).blockCause
    $serviceLog = (Get-ChildItem (Join-Path $env:ProgramData "ClaudeGuard\logs") -Filter "guardian-*.log" -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue }) -join "`n"
    Check "sleep/resume notifications registered (powrprof)" ($serviceLog -match "Sleep/resume notifications on")

    # --- Settings (WP-C): one elevated call, applied live, reported in the status ---------
    $out = (& $Exe --settings set require=tun block-inbound=on --yes) -join "`n"
    Check "settings: set accepted" ($LASTEXITCODE -eq 0) $out
    $applied = Wait-Until { $s = Read-Status; $s -and $s.settings.require -eq "Tun" -and $s.blockCause -eq "not-approved" } 15
    $results.settingsApplied = Read-Status
    Check "settings: Require=Tun withholds the local proxy port at once (blockCause not-approved)" ($applied -ge 0) ($results.settingsApplied | ConvertTo-Json -Depth 6 -Compress)
    $results.settingsAppliedMs = if ($applied -ge 0) { $applied } else { $null }
    if ($applied -lt 0) {
        # Why not: what the CLI said, what the live service reads, the file and its ACL, the service log.
        $results.settingsDiagnosis = [ordered]@{
            cliOutput = $out
            live = ((& $Exe --control status) -join "`n" | ConvertFrom-Json).status.settings
            file = Get-Content (Join-Path $env:ProgramData "ClaudeGuard\user-settings.json") -Raw -ErrorAction SilentlyContinue
            acl = (& icacls (Join-Path $env:ProgramData "ClaudeGuard\user-settings.json")) -join " | "
            serviceLog = @((Get-ChildItem (Join-Path $env:ProgramData "ClaudeGuard\logs") -Filter "guardian-*.log" -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName -ErrorAction SilentlyContinue }) | Select-String -Pattern "Settings|settings|Control|Inbound" | Select-Object -Last 15 | ForEach-Object { $_.Line })
        }
        Write-Host ("settings diagnosis: " + ($results.settingsDiagnosis | ConvertTo-Json -Depth 6))
    }
    $p = Probe "127.0.0.1" $proxy.Port 1000
    Check "settings: protected app blocked from the proxy port under Require=Tun" (-not $p.ok) $p
    $inbound = Wait-Until { $s = Read-Status; $s -and @($s.enforcement.apps | Where-Object { $_.inboundBlocked -eq $true }).Count -gt 0 } 15
    Check "settings: inbound blocking turned on live (no restart)" ($inbound -ge 0)
    Check "settings: the user's choice is reported" (@((Read-Status).settings.chosen) -contains "require") ((Read-Status).settings | ConvertTo-Json -Compress)
    $owner = (Get-Acl (Join-Path $env:ProgramData "ClaudeGuard\user-settings.json")).Owner
    Check "settings: user-settings.json is owned by Administrators/SYSTEM" ($owner -match "Administrators|SYSTEM") $owner
    $bad = (& $Exe --settings set require=any loopback=off --yes) -join "`n"
    Check "settings: an unknown key changes nothing (exit 2)" ($LASTEXITCODE -eq 2 -and (Read-Status).settings.require -eq "Tun") $bad
    & $Exe --settings set require=default block-inbound=default --yes | Out-Null
    $back = Wait-Until { $s = Read-Status; $s -and $s.state -eq "PathPermitted" -and @($s.enforcement.apps | Where-Object { $_.inboundBlocked -eq $true }).Count -eq 0 -and @($s.settings.chosen).Count -eq 0 } 20
    Check "settings: back to defaults re-permits and removes the inbound blocks" ($back -ge 0) (Read-Status | ConvertTo-Json -Depth 6 -Compress)
    Check "settings: proxy port reachable again" (Probe "127.0.0.1" $proxy.Port).ok

    # --- Emergency block and exit (WP-B): block first, only protected paths, no forced end unasked ---
    $claudeStandIn = Start-Listener $script:Probe   # a protected app that is running (console: no window)
    & $Exe --control hold | Out-Null
    Check "hold: accepted from the control pipe" ($LASTEXITCODE -eq 0) $LASTEXITCODE
    $held = Wait-Until { $s = Read-Status; $s -and $s.blockCause -eq "held" -and $s.hold -and $s.enforcement.permits -eq 0 } 10
    $results.holdToBlockedMs = if ($held -ge 0) { $held } else { $null }
    Check "hold: no permit, block cause 'held'" ($held -ge 0) (Read-Status | ConvertTo-Json -Depth 6 -Compress)
    $p = Probe "127.0.0.1" $proxy.Port 1000
    Check "hold: protected app blocked from the verified proxy port" (-not $p.ok) $p
    Check "hold: kept on disk for a restart" (Test-Path (Join-Path $env:ProgramData "ClaudeGuard\hold.json"))
    $restartAt = [datetime]::UtcNow
    Restart-Service $ServiceName
    $stillHeld = Wait-Until { $s = Read-Status; $s -and $s.blockCause -eq "held" -and ([datetime]$s.utc).ToUniversalTime() -gt $restartAt } 30
    Check "hold: still held after a service restart" ($stillHeld -ge 0) (Read-Status | ConvertTo-Json -Depth 6 -Compress)
    $out = (& $Exe --emergency-exit --yes) -join "`n"
    $exitCode = $LASTEXITCODE
    Check "emergency exit: blocks first, leaves a windowless process running without --force (exit 7)" ($exitCode -eq 7 -and -not $claudeStandIn.Process.HasExited -and $out -match "Blocked: the service holds Claude") $out
    $out = (& $Exe --emergency-exit --yes --force) -join "`n"
    $exitCode = $LASTEXITCODE
    $ended = $claudeStandIn.Process.WaitForExit(5000)
    Check "emergency exit --force: the protected process ended (exit 0)" ($exitCode -eq 0 -and $ended) $out
    Check "emergency exit: same-named processes outside the protected paths untouched (proxy core stand-ins)" (-not $proxy.Process.HasExited -and -not $other.Process.HasExited)
    & $Exe --control release | Out-Null
    $released = Wait-Until { $s = Read-Status; $s -and $s.state -eq "PathPermitted" -and -not $s.hold } 20
    Check "release: permitted again on the verified path" ($released -ge 0 -and (Probe "127.0.0.1" $proxy.Port).ok) (Read-Status | ConvertTo-Json -Depth 6 -Compress)
    Check "release: hold file removed" (-not (Test-Path (Join-Path $env:ProgramData "ClaudeGuard\hold.json")))

    # --- Observe mode (first real use): protection off for a chosen time, truthfully reported ---
    $observeFile = Join-Path $env:ProgramData "ClaudeGuard\observe.json"
    $out = ("no" | & $Exe --observe start 1) -join "`n"
    Check "observe: not started without an explicit yes (exit 1)" ($LASTEXITCODE -eq 1 -and -not (Test-Path $observeFile) -and (Read-Status).state -eq "PathPermitted") $out
    $out = (& $Exe --observe start 1 --yes) -join "`n"
    Check "observe: started by an elevated administrator (exit 0)" ($LASTEXITCODE -eq 0) $out
    $observing = Wait-Until { $s = Read-Status; $s -and $s.state -eq "Observing" -and $s.observe -and $s.protectedNow -eq $false } 15
    $results.observeStartMs = if ($observing -ge 0) { $observing } else { $null }
    $s = Read-Status
    Check "observe: reported as Observing, not protected, with what would happen (would permit the proxy port)" ($observing -ge 0 -and $s.observe.wouldPermit -eq $true -and (@($s.observe.wouldUse) -match "$($proxy.Port)").Count -gt 0) ($s | ConvertTo-Json -Depth 6 -Compress)
    Check "observe: the persistent blocks stay installed" ($s.enforcement.allAppsBlocked -eq $true) ($s.enforcement | ConvertTo-Json -Depth 4 -Compress)
    $o = Probe "127.0.0.1" $other.Port 1500
    Check "observe: protected app reaches a port Strict would block" $o.ok $o
    $owner = if (Test-Path $observeFile) { (Get-Acl $observeFile).Owner } else { "(no file)" }
    Check "observe: observe.json is owned by Administrators/SYSTEM" ($owner -match "Administrators|SYSTEM") $owner
    & $Exe --control hold | Out-Null
    $heldObs = Wait-Until { $s = Read-Status; $s -and $s.blockCause -eq "held" -and $s.enforcement.permits -eq 0 } 10
    $o = Probe "127.0.0.1" $other.Port 1000
    Check "observe: the emergency block wins (no permit while held)" ($heldObs -ge 0 -and -not $o.ok) (Read-Status | ConvertTo-Json -Depth 6 -Compress)
    & $Exe --control release | Out-Null
    $again = Wait-Until { $s = Read-Status; $s -and $s.state -eq "Observing" } 15
    Check "observe: resumes after the release while its time is not up" ($again -ge 0) (Read-Status | ConvertTo-Json -Depth 6 -Compress)

    # --- First-use timeline (D-061): decisions, step marks, Claude's connection counts ---
    $timelineFile = Join-Path $env:ProgramData "ClaudeGuard\timeline.jsonl"
    function Read-Timeline {
        if (-not (Test-Path $timelineFile)) { return @() }
        return @((Get-Content $timelineFile -Raw) -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { try { $_ | ConvertFrom-Json } catch { } })
    }
    $out = (& $Exe --observe mark "O6: quit the proxy client") -join "`n"
    Check "timeline: a first-use step mark is accepted from a plain CLI call (exit 0)" ($LASTEXITCODE -eq 0) $out
    $psi = [System.Diagnostics.ProcessStartInfo]::new($script:Probe)
    foreach ($a in @("hold", "127.0.0.1", "$($proxy.Port)", "3000")) { $psi.ArgumentList.Add($a) }
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.UseShellExecute = $false
    $holder = [System.Diagnostics.Process]::Start($psi)
    $holderLine = $holder.StandardOutput.ReadLine()
    $counted = Wait-Until { @(Read-Timeline | Where-Object { $_.k -eq "conn" -and $_.established -and (@($_.established.PSObject.Properties.Name) -match "verified proxy port $($proxy.Port)").Count -gt 0 }).Count -gt 0 } 45
    Check "timeline: the protected app's connection to the verified proxy port is counted by its local end" ($counted -ge 0) "$holderLine | $((Read-Timeline | Where-Object { $_.k -eq 'conn' } | Select-Object -Last 3 | ConvertTo-Json -Depth 5 -Compress))"
    try { $holder.StandardInput.WriteLine("quit"); [void]$holder.WaitForExit(3000) } catch { }
    $tl = Read-Timeline
    $kinds = @($tl | ForEach-Object { $_.k }) | Sort-Object -Unique
    Check "timeline: service start, decisions with what observe mode would do, the mark and the control change are recorded" (
        ($kinds -contains "service-start") -and
        @($tl | Where-Object { $_.k -eq "decision" -and $_.observe -and $_.observe.wouldPermit -eq $true }).Count -gt 0 -and
        @($tl | Where-Object { $_.k -eq "mark" -and $_.label -eq "O6: quit the proxy client" }).Count -eq 1 -and
        @($tl | Where-Object { $_.k -eq "control" -and $_.change -match "OBSERVE MODE STARTED" }).Count -gt 0) ($kinds -join ",")
    # Incidents (D-062): the emergency block (user) and Require=Tun (policy) earlier in this run
    # each opened an incident and closed it when the path was permitted again.
    # (The first one stays open across the service restart made while held: it is written as
    # incident-open-at-stop. The one made in observe mode ends with the release.)
    $userIds = @($tl | Where-Object { $_.k -eq "incident-start" -and $_.category -eq "user" -and $_.kind -eq "held" } | ForEach-Object { $_.id })
    $userIncident = $userIds.Count -gt 0
    $userEnd = @($tl | Where-Object { $_.k -eq "incident-end" -and $userIds -contains $_.id }) | Select-Object -First 1
    Check "incidents: an emergency block opened a 'user' incident that closed as recovered, with the engine's actions" ($userIncident -and $userEnd -and $userEnd.outcome -eq "recovered" -and $userEnd.durationMs -gt 0 -and @($userEnd.actions).Count -gt 0) (@($tl | Where-Object { $_.k -like "incident-*" }) | ConvertTo-Json -Depth 6 -Compress)
    Check "incidents: an incident open at a service stop is written as such" (@($tl | Where-Object { $_.k -eq "incident-open-at-stop" -and $userIds -contains $_.id }).Count -gt 0) ""
    Check "incidents: Require=Tun opened a 'policy' incident (not-approved)" (@($tl | Where-Object { $_.k -eq "incident-start" -and $_.category -eq "policy" -and $_.kind -eq "not-approved" }).Count -gt 0) (@($tl | Where-Object { $_.k -eq "incident-start" }) | ConvertTo-Json -Depth 4 -Compress)
    Check "timeline: startup readiness, facts snapshots (network, enforcement) and warnings are recorded" (
        @($tl | Where-Object { $_.k -eq "startup-ready" -and $_.msSinceServiceStart -ge 0 }).Count -gt 0 -and
        @($tl | Where-Object { $_.k -eq "facts" -and @($_.network).Count -gt 0 -and $_.enforcement.allAppsBlocked -eq $true }).Count -gt 0 -and
        @($tl | Where-Object { $_.k -eq "log" -and $_.level -eq "Warning" }).Count -gt 0 -and
        @($tl | Where-Object { $_.k -eq "engine" }).Count -gt 0) ($kinds -join ",")
    $raw = Get-Content $timelineFile -Raw
    Check "timeline: no full path, user name or IP address in it" ($raw -notmatch '[A-Za-z]:\\\\' -and $raw -notmatch '127\.0\.0\.1' -and $raw -notmatch [regex]::Escape($env:USERNAME)) (($raw -split "`n" | Select-Object -Last 5) -join " ")
    $diag = (& $Exe --feedback-report) -join "`n"
    $diagOk = $LASTEXITCODE -eq 0
    $diagJson = try { $diag | ConvertFrom-Json } catch { $null }
    Check "feedback report: whitelisted report, no full path or address (exit 0)" ($diagOk -and $diagJson -and $diagJson.status.state -eq "Observing" -and $diag -notmatch '[A-Za-z]:\\\\' -and $diag -notmatch '127\.0\.0\.1') $diag
    Check "feedback report: the summary lists incidents with outcomes, facts and warnings" ($diagJson -and $diagJson.timelineSummary.incidents.count -gt 0 -and @($diagJson.timelineSummary.incidents.items | Where-Object { $_.outcome -eq "recovered" }).Count -gt 0 -and $diagJson.timelineSummary.facts.snapshots -gt 0 -and $diagJson.timelineSummary.warningsAndErrors.count -gt 0) (($diagJson.timelineSummary.incidents.byKind | ConvertTo-Json -Depth 4 -Compress))
    Check "feedback report: carries the timeline summary (the step mark), version facts and the service log" ($diagJson -and @($diagJson.timelineSummary.marks | Where-Object { $_.label -eq "O6: quit the proxy client" }).Count -eq 1 -and $diagJson.environment.dotnet -and $diagJson.serviceLog.lines -gt 0 -and @($diagJson.timeline).Count -gt 0) (($diagJson.timelineSummary | ConvertTo-Json -Depth 4 -Compress))
    $results.diagnoseReport = $diagJson | Select-Object -Property * -ExcludeProperty timeline
    $out = (& $Exe --observe stop) -join "`n"
    $stopped = Wait-Until { $s = Read-Status; $s -and $s.state -eq "PathPermitted" -and -not $s.observe } 20
    $o = Probe "127.0.0.1" $other.Port 1000
    Check "observe: stop restores protection (Strict blocks the other port again)" ($stopped -ge 0 -and -not $o.ok -and (Probe "127.0.0.1" $proxy.Port).ok) "$out | $(Read-Status | ConvertTo-Json -Depth 6 -Compress)"
    Check "observe: file removed" (-not (Test-Path $observeFile))

    # --- Approved networks, step 1 (WP-F): local addresses only, no external request ---
    # The runner's own subnet: the interface of the lowest-metric IPv4 default route. (Not
    # Get-NetIPConfiguration: it throws on some runners when an interface maps to several adapters.)
    $route = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -ErrorAction Stop | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
    $nicIp = Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $route.InterfaceIndex -ErrorAction Stop | Where-Object { $_.PrefixOrigin -ne "WellKnown" } | Select-Object -First 1
    Check "approved networks: the runner's subnet was found" ($null -ne $nicIp) ($route | Out-String)
    $subnet = [System.Net.IPNetwork]::new([System.Net.IPAddress]::Parse($nicIp.IPAddress), [int]$nicIp.PrefixLength)
    $subnet = [System.Net.IPNetwork]::Parse(("{0}/{1}" -f $subnet.BaseAddress, $subnet.PrefixLength))
    $out = (& $Exe --settings set local-networks=203.0.113.0/24 --yes) -join "`n"
    $away = Wait-Until { $s = Read-Status; $s -and $s.enforcement.permits -eq 0 -and ($s.evidence.notes -match "no active adapter is on 203.0.113.0/24") } 15
    $statusText = Get-Content $StatusFile -Raw
    Check "approved networks: not on the listed network -> no permit" ($away -ge 0 -and -not (Probe "127.0.0.1" $proxy.Port 1000).ok) "$out | $statusText"
    Check "approved networks: the adapter's address is not in the status" (-not $statusText.Contains($nicIp.IPAddress))
    $out = (& $Exe --settings set "local-networks=$($subnet.BaseAddress)/$($subnet.PrefixLength)" --yes) -join "`n"
    $onHome = Wait-Until { $s = Read-Status; $s -and $s.state -eq "PathPermitted" -and ($s.evidence.notes -match "Approved networks: on ") } 15
    Check "approved networks: on the runner's own subnet -> permitted" ($onHome -ge 0 -and (Probe "127.0.0.1" $proxy.Port).ok) "$out | $(Get-Content $StatusFile -Raw)"
    & $Exe --settings set local-networks=default --yes | Out-Null
    $back = Wait-Until { $s = Read-Status; $s -and $s.state -eq "PathPermitted" -and -not ($s.evidence.notes -match "Approved networks") } 15
    Check "approved networks: back to default (not checked)" ($back -ge 0)

    # --- Heartbeat interval from the settings (all v0.3 settings changeable in the UI) ---
    $out = (& $Exe --settings set heartbeat=60 --yes) -join "`n"
    $hb = Wait-Until { $s = Read-Status; $s -and $s.settings.heartbeatMinutes -eq 60 -and ($s.settings.chosen -contains "heartbeatMinutes") } 15
    Check "heartbeat: the running service uses the interval from the settings" ($hb -ge 0) "$out | $(Get-Content $StatusFile -Raw)"
    & $Exe --settings set heartbeat=default --yes | Out-Null
    $hbBack = Wait-Until { $s = Read-Status; $s -and $s.settings.heartbeatMinutes -eq 15 -and -not ($s.settings.chosen -contains "heartbeatMinutes") } 15
    Check "heartbeat: back to the default" ($hbBack -ge 0) ((Read-Status).settings | ConvertTo-Json -Depth 4 -Compress)

    $running = Global-Settings
    Check "global settings unchanged while running" (Same-Settings $running $before) @{ before = $before; running = $running }

    # --- Idle overhead (watchdog 60 s, loopback Strict, Configured path) --------------
    $results.idle = Measure-Idle "Configured lab path verified, discovery on (nothing found)"
    Write-Host ("idle: " + ($results.idle | ConvertTo-Json -Compress))
    Check "service owns no sockets (no network requests)" ($results.idle.tcpConnections -eq 0 -and $results.idle.udpEndpoints -eq 0) $results.idle

    # --- A second instance after minutes of running (v0.3.3 field report) --------------
    # The single-instance mutex must still be held after the service has run and collected
    # garbage for a while; started by hand, ClaudeGuard.exe must not start a backend at all.
    $gc = (Read-Status).runtime
    foreach ($case in @(@{ args = @("--console"); exit = 1; text = "Another instance" }, @{ args = @(); exit = 2; text = "background service" })) {
        $out = Join-Path $Work ("second-" + [guid]::NewGuid().ToString("N") + ".txt")
        $params = @{ FilePath = $Exe; PassThru = $true; RedirectStandardOutput = $out; RedirectStandardError = "$out.err"; WindowStyle = "Hidden" }
        if ($case.args.Count -gt 0) { $params.ArgumentList = $case.args }
        $p = Start-Process @params
        $done = Wait-Until { $p.HasExited } 30
        if ($done -lt 0) { $p | Stop-Process -Force -ErrorAction SilentlyContinue }
        $text = (Get-Content $out -Raw -ErrorAction SilentlyContinue) + (Get-Content "$out.err" -Raw -ErrorAction SilentlyContinue)
        Check "second instance ($(if ($case.args) { $case.args -join ' ' } else { 'no arguments' })) after $([int]((Get-Date) - (Get-Process -Id (Service-Pid)).StartTime).TotalMinutes) min of service ($($gc.gen2) gen2 GCs): refused, exit $($case.exit)" ($done -ge 0 -and $p.ExitCode -eq $case.exit -and $text -match $case.text) @{ exit = $(if ($done -ge 0) { $p.ExitCode }); out = $text }
    }
    $after = Read-Status
    Check "second instance: the service's permit is untouched (still PathPermitted, proxy reachable)" ($after.state -eq "PathPermitted" -and (Probe "127.0.0.1" $proxy.Port).ok -and -not ((Get-ChildItem (Join-Path $env:ProgramData "ClaudeGuard\logs") -Filter "guardian-*.log" | ForEach-Object { Get-Content $_.FullName -Raw }) -join "`n" -match "not created by this instance")) $after.state

    # --- Crash -------------------------------------------------------------------------
    # The restarted instance reads the config again: switch to a 10 s watchdog so the
    # core-comes-back check below does not wait a full production minute.
    $settings.Protection.WatchdogSeconds = 10
    $settings | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $Install "appsettings.json") -Encoding utf8
    $oldPid = Service-Pid
    Stop-Process -Id $oldPid -Force
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $c = Probe "127.0.0.1" $proxy.Port 1000
    $results.afterCrashFirstProbe = [ordered]@{ ok = $c.ok; socketError = $c.socketError; msSinceKill = [int]$sw.ElapsedMilliseconds }
    Check "permit gone right after the service is killed" (-not $c.ok) $c
    & $Exe --status | Out-Null
    Check "blocks still in force after the crash" ($LASTEXITCODE -eq 0) $LASTEXITCODE
    $restarted = Wait-Until { $n = Service-Pid; $n -and $n -ne 0 -and $n -ne $oldPid } 30
    $repermitted = Wait-Until { $s = Read-Status; $s -and $s.state -eq "PathPermitted" -and $s.generation -ge 1 -and (Probe "127.0.0.1" $proxy.Port 500).ok } 30
    $results.crashToRestartedMs = if ($restarted -ge 0) { $restarted } else { $null }
    Check "SCM restarted the service after the crash" ($restarted -ge 0)
    Check "permit back after the restart" ($repermitted -ge 0)

    # --- Proxy core exits / comes back -------------------------------------------------
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proxy.Process.Kill()
    $revoked = Wait-Until { $s = Read-Status; $s -and $s.state -ne "PathPermitted" } 15
    $results.coreExitToRevokedMs = if ($revoked -ge 0) { $revoked } else { $null }
    $results.statusAfterCoreExit = Read-Status
    Check "permit revoked when the proxy core exits" ($revoked -ge 0)
    Check "status: block cause names the missing path" ($results.statusAfterCoreExit.blockCause -in @("no-verified-path", "settling")) $results.statusAfterCoreExit.blockCause

    $proxy = Start-Listener $Core $proxy.Port
    $regranted = Wait-Until { $s = Read-Status; $s -and $s.state -eq "PathPermitted" } 30
    $results.coreBackToRegrantedMs = if ($regranted -ge 0) { $regranted } else { $null }
    Check "permit re-granted after the core is back (watchdog)" ($regranted -ge 0)
    Check "proxy port reachable again" (Probe "127.0.0.1" $proxy.Port).ok

    # --- Stop --------------------------------------------------------------------------
    Stop-Service $ServiceName
    $s = Probe "127.0.0.1" $proxy.Port 1000
    Check "service stopped: protected app blocked" (-not $s.ok) $s
    & $Exe --status | Out-Null
    Check "service stopped: blocks in force (--status exit 0)" ($LASTEXITCODE -eq 0) $LASTEXITCODE
    & $Exe --control status | Out-Null
    Check "service stopped: control pipe gone (--control exit 3)" ($LASTEXITCODE -eq 3) $LASTEXITCODE

    # --- Uninstall ---------------------------------------------------------------------
    $results.wfpBeforeUninstall = ClaudeGuard-WfpObjects $Work
    Check "service stopped: exactly the 2 block filters left (netsh)" ($results.wfpBeforeUninstall.filterKeys.Count -eq 2) $results.wfpBeforeUninstall
    & $Exe --panic-reset | Write-Host
    Check "--panic-reset succeeded" ($LASTEXITCODE -eq 0) $LASTEXITCODE
    sc.exe delete $ServiceName | Out-Null
    $results.wfpAfterUninstall = ClaudeGuard-WfpObjects $Work
    $w = $results.wfpAfterUninstall
    Check "no WFP object of ClaudeGuard left (filters, provider, sublayer; netsh)" ($w.filterXmlHits.Count -eq 0 -and $w.stateProviderHits -eq 0 -and $w.stateSublayerHits -eq 0) $w
    $statusJson = (& $Exe --status) -join "`n" | ConvertFrom-Json
    Check "provider and sublayer removed" (-not $statusJson.baseObjectsPresent)
    Check "protected app unblocked after uninstall" (Probe "127.0.0.1" $proxy.Port).ok
    $after = Global-Settings
    Check "global settings unchanged after uninstall" (Same-Settings $after $before) @{ before = $before; after = $after }

    # --- Shipped defaults: Adapters + discovery, nothing to find -----------------------
    Set-Content (Join-Path $Install "appsettings.json") $shipped -Encoding utf8 -NoNewline
    Remove-Item $StatusFile -ErrorAction SilentlyContinue
    sc.exe create $ServiceName binPath= "`"$Exe`"" start= demand obj= LocalSystem | Out-Null
    New-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name Environment -PropertyType MultiString -Value @("DOTNET_GCgen0size=400000") -Force | Out-Null   # as the installer sets it
    Start-Service $ServiceName
    $up = Wait-Until { $s = Read-Status; $s -and $s.state } 30
    Check "shipped defaults: service starts and writes status" ($up -ge 0)
    $results.idleShippedDefaults = Measure-Idle "shipped appsettings.json: Source=Adapters, discovery on; no proxy client, no Claude installed"
    $results.statusShippedDefaults = Read-Status
    Write-Host ("idle (shipped defaults): " + ($results.idleShippedDefaults | ConvertTo-Json -Compress))
    Check "shipped defaults: service owns no sockets" ($results.idleShippedDefaults.tcpConnections -eq 0 -and $results.idleShippedDefaults.udpEndpoints -eq 0) $results.idleShippedDefaults
    Check "shipped defaults: not permitted without a proxy client" ($results.statusShippedDefaults.state -ne "PathPermitted") $results.statusShippedDefaults
    Stop-Service $ServiceName
    & $Exe --panic-reset | Out-Null
    sc.exe delete $ServiceName | Out-Null
    $after2 = Global-Settings
    Check "shipped defaults: global settings unchanged after uninstall" (Same-Settings $after2 $before) @{ before = $before; after = $after2 }
}
catch {
    $failures.Add("script error: $_ at $($_.InvocationInfo.PositionMessage)")
    Write-Host "ERROR: $_"
}
finally {
    foreach ($l in $listeners) { if (-not $l.HasExited) { $l.Kill() } }
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
        if (Test-Path (Join-Path $Install "ClaudeGuard.exe")) { & (Join-Path $Install "ClaudeGuard.exe") --uninstall-wfp | Out-Null }
        sc.exe delete $ServiceName | Out-Null
    }

    Write-Results $OutFile
    $logs = Join-Path $env:ProgramData "ClaudeGuard\logs"
    if (Test-Path $logs) { Copy-Item $logs (Join-Path (Split-Path $OutFile) "service-logs") -Recurse -Force }
}

Throw-IfFailed
