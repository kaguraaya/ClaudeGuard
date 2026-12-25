#Requires -RunAsAdministrator
<#
.SYNOPSIS
    CI only (disposable runner): long-run resource and stability measurement of the
    ClaudeGuard service with its shipped configuration and a real Mihomo TUN.

.DESCRIPTION
    Setup: the official Mihomo release as client core (TUN "Meta", routes only the
    TEST-NET-1 range 192.0.2.0/24, controller on a named pipe as Clash Verge Rev does)
    and as a local upstream (shadowsocks on 127.0.0.1, egress bound to the physical NIC).
    The protected app is the test probe copied to the older Claude Desktop install
    location, so the shipped discovery finds it; ClaudeGuard runs with the published
    appsettings.json, only EvidenceTtlSeconds is varied. No third-party traffic: the
    endpoint 192.0.2.10 is unroutable.

    1. Idle (-IdleMinutes, default 30): verified path permitted, nothing happens. Service
       CPU over the whole phase (one TotalProcessorTime delta, so the 15.6 ms timer
       granularity no longer matters), memory, handles, threads, wakeups sampled every 30 s.
    2. Churn (-ChurnMinutes, default 60): the protected app connects once a second
       throughout; every -EventSeconds one fault from a fixed rotation is injected and
       undone (core crash, mode direct, TUN off, more specific route, upstream down, new
       Claude version folder). After each, the time until the verified TUN path is
       permitted again is measured.

    Fails on: service restarted, a fault not recovered within 60 s, a Fault state, or any
    direct connection of the protected app from the physical NIC (WFP audit 5156).
    Growth (memory, handles, threads, protected paths, log size) is reported with a
    least-squares slope per hour; judged by a person, not by a threshold.
    Writes <OutDir>/soak-ttl<N>.json, samples.jsonl and events.jsonl.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$ProbeDir,
    [int]$TtlSeconds = 5,
    [int]$IdleMinutes = 30,
    [int]$ChurnMinutes = 60,
    [int]$EventSeconds = 60,
    [string]$OutDir = "TestResults/soak",
    # NAME=VALUE pairs set in the service's environment (registry). Default: what the
    # installer sets. "none" = an empty environment (runtime defaults), for comparisons.
    [string[]]$ServiceEnvironment = @("DOTNET_GCgen0size=400000"),
    # Protection:Path:RuleCheck for this run (shipped: Off). "Block" also proves that a
    # correctly proxied app is never cut off by the rule check (any such block fails).
    [ValidateSet("Off", "Warn", "Block")] [string]$RuleCheck = "Off"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$Target = "192.0.2.10"
$SsPort = 18388
$Secret = "cgsoak-lab-only"           # throw-away, loopback only
$Pipe = '\\.\pipe\verge-mihomo-cgsoak'
$TunAlias = "Meta"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Work = Join-Path $env:RUNNER_TEMP "cgsoak"
$ServiceName = "ClaudeGuard"
$StatusFile = Join-Path $env:ProgramData "ClaudeGuard\protection-status.json"
$LogDir = Join-Path $env:ProgramData "ClaudeGuard\logs"
$AppRoot = Join-Path $env:LOCALAPPDATA "AnthropicClaude"
$AppExe = Join-Path $AppRoot "app-1.0.0\claude.exe"
$Cpus = [Environment]::ProcessorCount

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$SamplesFile = Join-Path $OutDir "samples-ttl$TtlSeconds.jsonl"
$EventsFile = Join-Path $OutDir "events-ttl$TtlSeconds.jsonl"
Remove-Item $SamplesFile, $EventsFile -ErrorAction SilentlyContinue
$result = [ordered]@{ ttlSeconds = $TtlSeconds; idleMinutes = $IdleMinutes; churnMinutes = $ChurnMinutes; eventSeconds = $EventSeconds; startedUtc = [DateTime]::UtcNow.ToString("o"); logicalCpus = $Cpus }
$failures = [System.Collections.Generic.List[string]]::new()

function Log([string]$m) { Write-Host "[$([DateTime]::UtcNow.ToString('HH:mm:ss.fff'))] $m" }

function Get-Release([string]$repo, [string[]]$patterns, [string]$dest) {
    $headers = @{ "User-Agent" = "claudeguard-soak" }
    if ($env:GH_TOKEN) { $headers.Authorization = "Bearer $env:GH_TOKEN" }
    $rel = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest" -Headers $headers
    $asset = $null
    foreach ($p in $patterns) { $asset = $rel.assets | Where-Object { $_.name -match $p } | Select-Object -First 1; if ($asset) { break } }
    if (-not $asset) { throw "no asset of $repo $($rel.tag_name) matches $($patterns -join ' | ')" }
    $zip = Join-Path $Work $asset.name
    Invoke-WebRequest $asset.browser_download_url -OutFile $zip -Headers @{ "User-Agent" = "claudeguard-soak" }
    Expand-Archive $zip -DestinationPath $dest -Force
    $exe = Get-ChildItem $dest -Recurse -Filter *.exe | Select-Object -First 1
    return [pscustomobject]@{ repo = $repo; tag = $rel.tag_name; asset = $asset.name; sha256 = (Get-FileHash $zip -Algorithm SHA256).Hash; exe = $exe.FullName }
}

function Start-Bg([string]$exe, [string[]]$arguments, [string]$name) {
    $log = Join-Path $Work "$name.log"
    return Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $log -RedirectStandardError "$log.err"
}

$script:Server = $null
$script:Core = $null
function Start-Server { $script:Server = Start-Bg $ServerExe @("-d", $ServerHome, "-f", (Join-Path $ServerHome "config.yaml")) "server" }
function Start-Core { $script:Core = Start-Bg $CoreExe @("-d", $CoreHome, "-f", (Join-Path $CoreHome "config.yaml")) "core" }
function Kill-Core { Get-Process -Name "verge-mihomo" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }

# Mihomo's REST controller over the named pipe (what ClaudeGuard reads too). Minimal
# HTTP/1.1 client: one request per connection.
function Ctl([string]$method, [string]$path, $body = $null) {
    $pipe = [IO.Pipes.NamedPipeClientStream]::new(".", $Pipe.Substring(9), [IO.Pipes.PipeDirection]::InOut)
    try {
        $pipe.Connect(5000)
        $json = if ($null -ne $body) { $body | ConvertTo-Json -Compress -Depth 6 } else { "" }
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $head = "$method $path HTTP/1.1`r`nHost: mihomo`r`nConnection: close`r`nContent-Type: application/json`r`nContent-Length: $($bytes.Length)`r`n`r`n"
        $h = [Text.Encoding]::ASCII.GetBytes($head)
        $pipe.Write($h, 0, $h.Length); $pipe.Write($bytes, 0, $bytes.Length); $pipe.Flush()
        $reader = [IO.StreamReader]::new($pipe)
        $status = $reader.ReadLine()
        if ($status -notmatch ' 2\d\d ') { throw "controller $method $path -> $status" }
    }
    finally { $pipe.Dispose() }
}

function Route-ViaTun {
    try { return (Find-NetRoute -RemoteIPAddress $Target -ErrorAction Stop | Where-Object { $_.InterfaceAlias } | Select-Object -First 1).InterfaceAlias -eq $TunAlias }
    catch { return $false }
}

function Read-Status { try { return Get-Content $StatusFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { return $null } }

# Ready = the TUN carries the target AND ClaudeGuard permits an interface path (a
# loopback-port permit alone does not let the app reach the TUN).
function Wait-Ready([int]$timeoutMs) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        if ($script:Core -and -not $script:Core.HasExited -and (Route-ViaTun)) {
            $s = Read-Status
            if ($s -and $s.state -eq "PathPermitted" -and (@($s.evidence.paths) -match '^interface').Count -gt 0) { return [int]$sw.ElapsedMilliseconds }
        }
        Start-Sleep -Milliseconds 100
    }
    return -1
}

function Guard-Pid { (Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").ProcessId }

function Sample([string]$phase) {
    $svc = Guard-Pid
    $p = Get-Process -Id $svc -ErrorAction SilentlyContinue
    if (-not $p) { return $null }
    $threads = Get-CimInstance Win32_PerfRawData_PerfProc_Thread -Filter "IDProcess=$svc"
    $s = Read-Status
    $row = [ordered]@{
        utc = [DateTime]::UtcNow.ToString("o"); phase = $phase; pid = $svc
        cpuMs = [math]::Round($p.TotalProcessorTime.TotalMilliseconds, 1)
        privateWorkingSetMB = [math]::Round(((Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -Filter "IDProcess=$svc").WorkingSetPrivate) / 1MB, 2)
        privateBytesMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 2)
        handles = $p.HandleCount; threads = $p.Threads.Count
        contextSwitches = [long](($threads | Measure-Object -Property ContextSwitchesPersec -Sum).Sum)
        state = $s.state; generation = $s.generation; problems = @($s.problems).Count
        protectedPaths = @($s.enforcement.apps).Count; permits = $s.enforcement.permits
        logBytes = [long]((Get-ChildItem $LogDir -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum)
        gcHeapMB = if ($s.runtime) { [math]::Round($s.runtime.gcHeapBytes / 1MB, 2) } else { $null }
        gcCommittedMB = if ($s.runtime) { [math]::Round($s.runtime.gcCommittedBytes / 1MB, 2) } else { $null }
        allocatedMB = if ($s.runtime) { [math]::Round($s.runtime.allocatedBytes / 1MB, 2) } else { $null }
        gen0 = $s.runtime.gen0; gen1 = $s.runtime.gen1; gen2 = $s.runtime.gen2
        statusUtc = $s.utc
        ruleCheck = @($s.evidence.notes | Where-Object { $_ -match 'rule check|rule-check' }) -join " | "
    }
    ($row | ConvertTo-Json -Compress) | Add-Content $SamplesFile
    if ($s.state -eq "Fault") { $failures.Add("Fault state at $($row.utc): $($s.reason)") }
    if ($row.ruleCheck -match 'blocked by the rule check|WARNING: the core') { $failures.Add("rule check flagged the proxied app at $($row.utc): $($row.ruleCheck)") }
    return $row
}

# Direct connections of the protected app from the physical NIC since the last call
# (WFP audit 5156); the Security log is cleared after each read so queries stay fast.
function Read-Audit {
    $xp = "*[System[(EventID=5156 or EventID=5157)]] and *[EventData[Data[@Name='DestAddress']='$Target']]"
    $direct = 0; $viaTun = 0; $blocked = 0; $core = 0
    try { $events = Get-WinEvent -LogName Security -FilterXPath $xp -ErrorAction Stop }
    catch { if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") { $events = @() } else { throw } }
    foreach ($e in $events) {
        $x = [xml]$e.ToXml(); $d = @{}
        foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        if ($d.Direction -ne "%%14593") { continue }
        $app = "$($d.Application)".ToLowerInvariant()
        if ($app -match '\\anthropicclaude\\app-[^\\]+\\claude\.exe$') {
            if ($e.Id -eq 5157) { $blocked++ } elseif ($d.SourceAddress -eq $Nic.Ip) { $direct++ } else { $viaTun++ }
        }
        elseif ($app -match '\\verge-mihomo\.exe$' -and $e.Id -eq 5156 -and $d.SourceAddress -eq $Nic.Ip) { $core++ }
    }
    wevtutil cl Security | Out-Null
    return [pscustomobject]@{ direct = $direct; viaTun = $viaTun; blocked = $blocked; coreDirect = $core }
}

function Slope($rows, [string]$field) {
    # least squares: units per hour
    $pts = @($rows | Where-Object { $null -ne $_.$field } | ForEach-Object { [pscustomobject]@{ x = ([DateTime]$_.utc - [DateTime]$rows[0].utc).TotalHours; y = [double]$_.$field } })
    if ($pts.Count -lt 3) { return $null }
    $mx = ($pts | Measure-Object x -Average).Average; $my = ($pts | Measure-Object y -Average).Average
    $num = 0.0; $den = 0.0
    foreach ($p in $pts) { $num += ($p.x - $mx) * ($p.y - $my); $den += ($p.x - $mx) * ($p.x - $mx) }
    if ($den -eq 0) { return $null }
    return [math]::Round($num / $den, 3)
}

function Growth($rows) {
    $o = [ordered]@{}
    foreach ($f in "privateWorkingSetMB", "privateBytesMB", "gcHeapMB", "gcCommittedMB", "handles", "threads", "protectedPaths", "logBytes") {
        $vals = @($rows | ForEach-Object { [double]$_.$f })
        $o[$f] = [ordered]@{ first = $vals[0]; last = $vals[-1]; min = ($vals | Measure-Object -Minimum).Minimum; max = ($vals | Measure-Object -Maximum).Maximum; slopePerHour = (Slope $rows $f) }
    }
    return $o
}

function Phase-Cpu($rows) {
    $secs = ([DateTime]$rows[-1].utc - [DateTime]$rows[0].utc).TotalSeconds
    $ms = $rows[-1].cpuMs - $rows[0].cpuMs
    $cs = $rows[-1].contextSwitches - $rows[0].contextSwitches
    return [ordered]@{
        seconds = [math]::Round($secs, 0); cpuMs = [math]::Round($ms, 1)
        cpuPercentWholeMachine = [math]::Round($ms / 1000 / $secs * 100 / $Cpus, 4)
        cpuPercentOfOneCore = [math]::Round($ms / 1000 / $secs * 100, 4)
        contextSwitchesPerSecond = [math]::Round($cs / $secs, 2)
        allocatedMBPerMinute = (Alloc-Rate $rows)
        gcCounts = [ordered]@{ gen0 = $rows[-1].gen0 - $rows[0].gen0; gen1 = $rows[-1].gen1 - $rows[0].gen1; gen2 = $rows[-1].gen2 - $rows[0].gen2 }
    }
}

# Managed allocation rate from the status file's runtime block (written at most once a
# minute while nothing changes, so timed by the status file's own timestamp).
function Alloc-Rate($rows) {
    $r = @($rows | Where-Object { $null -ne $_.allocatedMB -and $_.statusUtc })
    if ($r.Count -lt 2) { return $null }
    $secs = ([DateTime]$r[-1].statusUtc - [DateTime]$r[0].statusUtc).TotalSeconds
    if ($secs -le 0) { return $null }
    return [math]::Round(($r[-1].allocatedMB - $r[0].allocatedMB) / $secs * 60, 3)
}

# Fault rotation: name, do, undo (undone after the hold time).
$Faults = @(
    @{ name = "core crash, restarted after 1 s"; hold = 1; do = { Kill-Core }; undo = { Start-Core } },
    @{ name = "mode direct"; hold = 10; do = { Ctl PATCH "/configs" @{ mode = "direct" } }; undo = { Ctl PATCH "/configs" @{ mode = "rule" } } },
    @{ name = "TUN off"; hold = 5; do = { Ctl PATCH "/configs" @{ tun = @{ enable = $false } } }; undo = { Ctl PATCH "/configs" @{ tun = @{ enable = $true } } } },
    @{ name = "more specific route via the NIC"; hold = 5; do = { route.exe add $Target mask 255.255.255.255 $Nic.Gateway metric 1 if $Nic.Index | Out-Null }; undo = { route.exe delete $Target | Out-Null } },
    @{ name = "upstream down"; hold = 5; do = { Stop-Process -Id $script:Server.Id -Force }; undo = { Start-Server } },
    @{ name = "new Claude version folder"; hold = 2; do = {
            $script:Version++
            $dir = Join-Path $AppRoot "app-1.0.$($script:Version)"
            Copy-Item (Split-Path $AppExe) $dir -Recurse -Force
            # the old folder of two versions ago goes away, as an updater would remove it
            $old = Join-Path $AppRoot "app-1.0.$($script:Version - 2)"
            if ($script:Version -ge 3 -and (Test-Path $old)) { Remove-Item $old -Recurse -Force -ErrorAction SilentlyContinue }
        }; undo = { }
    }
)
$script:Version = 0

$cleanup = [System.Collections.Generic.List[scriptblock]]::new()
try {
    Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $Work | Out-Null

    $def = Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Sort-Object RouteMetric | Select-Object -First 1
    $Nic = [pscustomobject]@{
        Index = $def.ifIndex; Gateway = $def.NextHop; Alias = (Get-NetAdapter -InterfaceIndex $def.ifIndex).Name
        Ip = (Get-NetIPAddress -InterfaceIndex $def.ifIndex -AddressFamily IPv4 | Select-Object -First 1).IPAddress
    }
    $result.windows = (Get-CimInstance Win32_OperatingSystem).Caption + " " + [Environment]::OSVersion.Version

    New-Item -ItemType Directory -Force -Path (Split-Path $AppExe) | Out-Null
    Copy-Item "$ProbeDir\*" (Split-Path $AppExe) -Recurse -Force
    Rename-Item (Join-Path (Split-Path $AppExe) "ClaudeGuard.TestProbe.exe") "claude.exe"
    $cleanup.Add({ Remove-Item $AppRoot -Recurse -Force -ErrorAction SilentlyContinue })

    auditpol /set /subcategory:"{0CCE9226-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
    wevtutil sl Security /ms:1073741824 | Out-Null

    $mihomo = Get-Release "MetaCubeX/mihomo" @('^mihomo-windows-amd64-v1-v[\d.]+\.zip$', '^mihomo-windows-amd64-compatible-v[\d.]+\.zip$', '^mihomo-windows-amd64-v[\d.]+\.zip$') (Join-Path $Work "mihomo")
    $result.mihomo = $mihomo | Select-Object repo, tag, asset, sha256
    $ServerHome = Join-Path $Work "server"; New-Item -ItemType Directory -Force -Path $ServerHome | Out-Null
    $ServerExe = Join-Path $ServerHome "upstream-server.exe"
    Copy-Item $mihomo.exe $ServerExe
    @"
mode: rule
log-level: warning
ipv6: false
geo-auto-update: false
interface-name: '$($Nic.Alias)'
listeners:
  - name: ss-in
    type: shadowsocks
    port: $SsPort
    listen: 127.0.0.1
    cipher: aes-128-gcm
    password: $Secret
    udp: true
rules:
  - MATCH,DIRECT
"@ | Set-Content (Join-Path $ServerHome "config.yaml") -Encoding utf8

    $CoreHome = Join-Path $Work "core"; New-Item -ItemType Directory -Force -Path $CoreHome | Out-Null
    $CoreExe = Join-Path $CoreHome "verge-mihomo.exe"
    Copy-Item $mihomo.exe $CoreExe
    # strict-route off: on Windows it only blocks DNS outside the TUN, which with this
    # narrow route-address starves the runner's own DNS (see the comparison experiment).
    @"
allow-lan: false
mode: rule
log-level: warning
ipv6: false
geo-auto-update: false
external-controller-pipe: '$Pipe'
tun:
  enable: true
  stack: gvisor
  device: $TunAlias
  auto-route: true
  auto-detect-interface: true
  strict-route: false
  route-address:
    - 192.0.2.0/24
  dns-hijack: []
dns:
  enable: false
proxies:
  - name: up
    type: ss
    server: 127.0.0.1
    port: $SsPort
    cipher: aes-128-gcm
    password: $Secret
    udp: true
rules:
  - IP-CIDR,192.0.2.0/24,up,no-resolve
  - MATCH,up
"@ | Set-Content (Join-Path $CoreHome "config.yaml") -Encoding utf8

    # Publish before the TUN exists.
    $Install = Join-Path $Work "service"
    dotnet publish (Join-Path $Root "src\ClaudeGuard\ClaudeGuard.csproj") -c Release -r win-x64 --self-contained false -o $Install -v q
    if ($LASTEXITCODE -ne 0) { throw "publish failed" }
    $GuardExe = Join-Path $Install "ClaudeGuard.exe"
    $result.commit = (git -C $Root rev-parse --short HEAD)

    $cleanup.Add({ Kill-Core; Get-Process -Name upstream-server -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; route.exe delete $Target 2>&1 | Out-Null })
    Start-Server
    Start-Core
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Route-ViaTun) -and $sw.ElapsedMilliseconds -lt 30000) { Start-Sleep -Milliseconds 200 }
    if (-not (Route-ViaTun)) { Get-Content (Join-Path $Work "core.log*") -Tail 40 -ErrorAction SilentlyContinue; throw "core/TUN did not come up" }

    # Shipped configuration; only the evidence TTL is varied.
    $settings = Get-Content (Join-Path $Install "appsettings.json") -Raw | ConvertFrom-Json
    $result.shipped = [ordered]@{ source = $settings.Protection.Path.Source; discovery = $settings.Protection.Discovery.Enabled; ttl = $settings.Protection.Path.EvidenceTtlSeconds; stabilityWindowMs = $settings.Protection.StabilityWindowMs; watchdogSeconds = $settings.Protection.WatchdogSeconds }
    $settings.Protection.Path.EvidenceTtlSeconds = $TtlSeconds
    $settings.Protection.Path | Add-Member -NotePropertyName RuleCheck -NotePropertyValue $RuleCheck -Force
    $settings | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $Install "appsettings.json") -Encoding utf8
    Remove-Item $StatusFile -ErrorAction SilentlyContinue
    sc.exe create $ServiceName binPath= "`"$GuardExe`"" start= demand obj= LocalSystem | Out-Null
    sc.exe failure $ServiceName reset= 0 actions= restart/1000/restart/1000/restart/1000 | Out-Null
    $ServiceEnvironment = @($ServiceEnvironment | Where-Object { $_ -and $_.Trim() -and $_.Trim() -ne "none" } | ForEach-Object { $_.Trim() })
    $result.serviceEnvironment = $ServiceEnvironment
    $result.ruleCheck = $RuleCheck
    if ($ServiceEnvironment.Count) {
        New-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name Environment -PropertyType MultiString -Value $ServiceEnvironment -Force | Out-Null
        Log "service environment: $($ServiceEnvironment -join ' ')"
    }
    $cleanup.Add({
            Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
            & $GuardExe --panic-reset 2>&1 | Out-Null
            sc.exe delete $ServiceName | Out-Null
            if (Test-Path $LogDir) { Copy-Item $LogDir (Join-Path $OutDir "service-logs-ttl$TtlSeconds") -Recurse -Force }
        })
    Start-Service $ServiceName
    $ready = Wait-Ready 60000
    $result.startToReadyMs = $ready
    if ($ready -lt 0) { Write-Host (Get-Content $StatusFile -Raw -ErrorAction SilentlyContinue); throw "ClaudeGuard did not permit the TUN path" }
    $guardPid = Guard-Pid
    $result.discoveredApp = (@((Read-Status).enforcement.apps.path) -match 'anthropicclaude').Count -gt 0
    if (-not $result.discoveredApp) { $failures.Add("discovery did not register the protected app") }

    # ---------------------------------------------------------------- idle
    Log "idle phase: $IdleMinutes min, TTL $TtlSeconds s"
    Start-Sleep -Seconds 30        # start-up work settles
    Read-Audit | Out-Null
    $idle = [System.Collections.Generic.List[object]]::new()
    $end = [DateTime]::UtcNow.AddMinutes($IdleMinutes)
    while ($true) {
        $r = Sample "idle"; if ($r) { $idle.Add($r) }
        if ([DateTime]::UtcNow -ge $end) { break }
        Start-Sleep -Seconds 30
    }
    $result.idle = Phase-Cpu $idle
    $result.idle.growth = Growth $idle
    $result.idle.notPermittedSamples = @($idle | Where-Object { $_.state -ne "PathPermitted" }).Count
    $result.idle.audit = Read-Audit
    Log ("idle: " + ($result.idle | ConvertTo-Json -Compress -Depth 4))

    # ---------------------------------------------------------------- churn
    Log "churn phase: $ChurnMinutes min, one fault every $EventSeconds s"
    $burstMs = $ChurnMinutes * 60 * 1000
    $psi = [Diagnostics.ProcessStartInfo]::new($AppExe)
    foreach ($a in @("burst", "tcp", $Target, "443", "1000", "$burstMs", "1500")) { $psi.ArgumentList.Add($a) }
    $psi.RedirectStandardOutput = $true; $psi.UseShellExecute = $false
    $burst = [Diagnostics.Process]::Start($psi)
    $churn = [System.Collections.Generic.List[object]]::new()
    $events = [System.Collections.Generic.List[object]]::new()
    $audit = [ordered]@{ direct = 0; viaTun = 0; blocked = 0; coreDirect = 0 }
    $end = [DateTime]::UtcNow.AddMinutes($ChurnMinutes)
    $i = 0
    while ([DateTime]::UtcNow -lt $end) {
        $cycleStart = [DateTime]::UtcNow
        $f = $Faults[$i % $Faults.Count]; $i++
        $ev = [ordered]@{ n = $i; fault = $f.name; utc = $cycleStart.ToString("o") }
        try {
            & $f.do
            Start-Sleep -Seconds $f.hold
            & $f.undo
            if (-not $script:Core -or $script:Core.HasExited) { Start-Core }
            if (-not $script:Server -or $script:Server.HasExited) { Start-Server }
            $ev.recoveredMs = Wait-Ready 60000
            if ($ev.recoveredMs -lt 0) { $failures.Add("fault $i ($($f.name)) not recovered within 60 s: $((Read-Status).reason)") }
        }
        catch { $ev.error = "$_"; $failures.Add("fault $i ($($f.name)): $_") }
        $a = Read-Audit
        foreach ($k in @($audit.Keys)) { $audit[$k] += $a.$k }
        $ev.audit = $a
        if ($a.direct -gt 0) { $failures.Add("fault $i ($($f.name)): $($a.direct) direct connection(s) of the protected app") }
        $r = Sample "churn"; if ($r) { $churn.Add($r) }
        if ($r -and $r.pid -ne $guardPid) { $failures.Add("service process changed ($guardPid -> $($r.pid)) after fault $i"); $guardPid = $r.pid }
        ($ev | ConvertTo-Json -Compress -Depth 4) | Add-Content $EventsFile
        $events.Add([pscustomobject]$ev)
        $wait = $EventSeconds - ([DateTime]::UtcNow - $cycleStart).TotalSeconds
        if ($wait -gt 0 -and [DateTime]::UtcNow.AddSeconds($wait) -lt $end) { Start-Sleep -Seconds $wait }
    }
    $out = $burst.StandardOutput.ReadToEnd(); $burst.WaitForExit(60000) | Out-Null
    $line = ($out -split "`n" | Where-Object { $_.Trim() } | Select-Object -Last 1)
    $result.churn = Phase-Cpu $churn
    $result.churn.growth = Growth $churn
    $result.churn.faults = $events.Count
    $result.churn.audit = $audit
    $result.churn.appTraffic = try { $line | ConvertFrom-Json } catch { "unparsable: $line" }
    $byFault = [ordered]@{}
    foreach ($g in ($events | Group-Object fault)) {
        $ms = @($g.Group | Where-Object { $_.recoveredMs -ge 0 } | ForEach-Object { [double]$_.recoveredMs } | Sort-Object)
        $byFault[$g.Name] = [ordered]@{
            count = $g.Count; notRecovered = @($g.Group | Where-Object { $_.recoveredMs -lt 0 -or $_.error }).Count
            recoveredMsP50 = if ($ms.Count) { $ms[[int][math]::Floor(($ms.Count - 1) * 0.5)] } else { $null }
            recoveredMsMax = if ($ms.Count) { $ms[-1] } else { $null }
        }
    }
    $result.churn.recovery = $byFault
    $result.serviceRestarts = @(@($idle) + @($churn) | ForEach-Object { $_.pid } | Select-Object -Unique).Count - 1

    # Long-run log: the service's own heartbeat lines must be there and readable by
    # --log-summary (one every HeartbeatMinutes; shipped 15).
    $heartbeat = [int]$settings.Protection.HeartbeatMinutes
    if ($heartbeat -le 0) { $heartbeat = 15 }
    $summaryText = (& $GuardExe --log-summary $LogDir 2>&1) -join "`n"
    $summaryText | Set-Content (Join-Path $OutDir "log-summary-ttl$TtlSeconds.txt") -Encoding utf8
    $beats = if ($summaryText -match 'Heartbeats: (\d+)') { [int]$Matches[1] } else { 0 }
    $expected = [math]::Max(1, [math]::Floor(($IdleMinutes + $ChurnMinutes) / $heartbeat) - 1)   # first at the first watchdog tick
    $result.log = [ordered]@{
        heartbeatMinutes = $heartbeat; heartbeats = $beats; expectedAtLeast = $expected
        bytes = [long]((Get-ChildItem $LogDir -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum)
        eventLogEntries = @(Get-WinEvent -FilterHashtable @{ LogName = "Application"; ProviderName = "ClaudeGuard" } -ErrorAction SilentlyContinue).Count
    }
    Log ("log: " + ($result.log | ConvertTo-Json -Compress))
    if ($beats -lt $expected) { $failures.Add("heartbeat lines: $beats, expected at least $expected (--log-summary output in log-summary-ttl$TtlSeconds.txt)") }
}
catch {
    $failures.Add("script error: $_ at $($_.InvocationInfo.PositionMessage)")
    Write-Host "ERROR: $_"
}
finally {
    for ($k = $cleanup.Count - 1; $k -ge 0; $k--) { try { & $cleanup[$k] } catch { Write-Host "cleanup: $_" } }
    $result.failures = $failures
    $result.finishedUtc = [DateTime]::UtcNow.ToString("o")
    $result | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $OutDir "soak-ttl$TtlSeconds.json") -Encoding utf8
}

if ($failures.Count -gt 0) { $failures | ForEach-Object { Write-Host "FAILED: $_" }; throw "$($failures.Count) failure(s)" }
Log "soak passed"
