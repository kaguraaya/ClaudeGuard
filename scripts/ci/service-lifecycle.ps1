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
    Writes TestResults/service-lifecycle.json; throws if any check fails.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$ProbeDir,
    [string]$OutFile = "TestResults/service-lifecycle.json",
    [int]$IdleSeconds = 60
)

$ErrorActionPreference = "Stop"
$ServiceName = "ClaudeGuard"
$ProviderKey = "5bc8688b-6840-4e71-99a6-8af204c23dcd"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Work = Join-Path $env:RUNNER_TEMP "cg-lifecycle"
$Install = Join-Path $Work "service"
$StatusFile = Join-Path $env:ProgramData "ClaudeGuard\protection-status.json"

$results = [ordered]@{}
$failures = [System.Collections.Generic.List[string]]::new()
$listeners = [System.Collections.Generic.List[System.Diagnostics.Process]]::new()

function Check([string]$name, [bool]$ok, $detail = $null) {
    $results["check: $name"] = [ordered]@{ ok = $ok; detail = $detail }
    if (-not $ok) { $failures.Add("$name $(if ($detail) { ($detail | ConvertTo-Json -Compress -Depth 5) })") }
    Write-Host ("[{0}] {1}" -f ($(if ($ok) { "PASS" } else { "FAIL" }), $name))
}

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

# Returns elapsed ms until the predicate holds, or -1 on timeout.
function Wait-Until([scriptblock]$predicate, [int]$timeoutSec) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $timeoutSec) {
        if (& $predicate) { return [int]$sw.ElapsedMilliseconds }
        Start-Sleep -Milliseconds 50
    }
    return -1
}

function Global-Settings {
    $dns = Get-DnsClientServerAddress -ErrorAction SilentlyContinue |
        Sort-Object InterfaceAlias, AddressFamily |
        ForEach-Object { "$($_.InterfaceAlias)|$($_.AddressFamily)|$($_.ServerAddresses -join ',')" }
    $v6 = Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue |
        Sort-Object Name | ForEach-Object { "$($_.Name)|$($_.Enabled)" }
    $fw = Get-NetFirewallProfile | Sort-Object Name | ForEach-Object { "$($_.Name)|$($_.DefaultOutboundAction)|$($_.DefaultInboundAction)|$($_.Enabled)" }
    $rules = (Get-NetFirewallRule -ErrorAction SilentlyContinue | Measure-Object).Count
    return [ordered]@{ dns = $dns; ipv6 = $v6; firewallProfiles = $fw; firewallRuleCount = $rules }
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

function ClaudeGuard-Filters {
    $xml = Join-Path $Work "filters.xml"
    netsh wfp show filters file="$xml" | Out-Null
    return (Select-String -Path $xml -Pattern $ProviderKey -SimpleMatch | Measure-Object).Count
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

    $settings = Get-Content (Join-Path $Install "appsettings.json") -Raw | ConvertFrom-Json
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
    $running = Global-Settings
    Check "global settings unchanged while running" (($running | ConvertTo-Json -Depth 5) -eq ($before | ConvertTo-Json -Depth 5)) @{ before = $before; running = $running }

    # --- Idle overhead (production defaults: watchdog 60 s, loopback Strict) ----------
    Start-Sleep -Seconds 20   # let start-up work (JIT, first refreshes) settle
    $svcPid = Service-Pid
    $p = Get-Process -Id $svcPid
    $cpu0 = $p.TotalProcessorTime; $cs0 = Context-Switches $svcPid; $t0 = [DateTime]::UtcNow
    Start-Sleep -Seconds $IdleSeconds
    $p.Refresh()
    $elapsed = ([DateTime]::UtcNow - $t0).TotalSeconds
    $cs1 = Context-Switches $svcPid
    $results.idle = [ordered]@{
        seconds = [math]::Round($elapsed, 1)
        warmupSeconds = 20
        watchdogSeconds = 60
        loopback = "Strict, nothing allowed (no periodic work)"
        cpuPercentOfOneCore = [math]::Round(($p.TotalProcessorTime - $cpu0).TotalSeconds / $elapsed * 100, 4)
        cpuMs = [math]::Round(($p.TotalProcessorTime - $cpu0).TotalMilliseconds, 1)
        privateMemoryMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 1)
        workingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 1)
        handles = $p.HandleCount
        threads = $p.Threads.Count
        contextSwitchesPerSecond = [math]::Round((Switch-Delta $cs0 $cs1) / $elapsed, 2)
        tcpConnections = (Get-NetTCPConnection -OwningProcess $svcPid -ErrorAction SilentlyContinue | Measure-Object).Count
        udpEndpoints = (Get-NetUDPEndpoint -OwningProcess $svcPid -ErrorAction SilentlyContinue | Measure-Object).Count
    }
    Write-Host ("idle: " + ($results.idle | ConvertTo-Json -Compress))
    Check "service owns no sockets (no network requests)" ($results.idle.tcpConnections -eq 0 -and $results.idle.udpEndpoints -eq 0) $results.idle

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

    # --- Uninstall ---------------------------------------------------------------------
    $results.filtersBeforeUninstall = ClaudeGuard-Filters
    & $Exe --panic-reset | Write-Host
    Check "--panic-reset succeeded" ($LASTEXITCODE -eq 0) $LASTEXITCODE
    sc.exe delete $ServiceName | Out-Null
    $results.filtersAfterUninstall = ClaudeGuard-Filters
    Check "no WFP filter of the ClaudeGuard provider left" ($results.filtersAfterUninstall -eq 0) $results.filtersAfterUninstall
    $statusJson = (& $Exe --status) -join "`n" | ConvertFrom-Json
    Check "provider and sublayer removed" (-not $statusJson.baseObjectsPresent)
    Check "protected app unblocked after uninstall" (Probe "127.0.0.1" $proxy.Port).ok
    $after = Global-Settings
    Check "global settings unchanged after uninstall" (($after | ConvertTo-Json -Depth 5) -eq ($before | ConvertTo-Json -Depth 5)) @{ before = $before; after = $after }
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

    $results.failures = $failures
    New-Item -ItemType Directory -Path (Split-Path $OutFile) -Force | Out-Null
    $results | ConvertTo-Json -Depth 8 | Set-Content $OutFile -Encoding utf8
    $logs = Join-Path $env:ProgramData "ClaudeGuard\logs"
    if (Test-Path $logs) { Copy-Item $logs (Join-Path (Split-Path $OutFile) "service-logs") -Recurse -Force }
}

if ($failures.Count -gt 0) {
    $failures | ForEach-Object { Write-Host "FAILED: $_" }
    throw "$($failures.Count) lifecycle check(s) failed"
}
