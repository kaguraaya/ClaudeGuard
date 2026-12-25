#Requires -RunAsAdministrator
<#
.SYNOPSIS
    CI only (disposable Windows runner): the comparison experiment of the v0.2 decision
    gate. Runs one group against real proxy cores and records traffic evidence.

.DESCRIPTION
    Groups (one per run):
      A   Mihomo (the Clash Verge Rev core) TUN, no ClaudeGuard
      B   sing-box (a v2rayN core) TUN, strict-route, no ClaudeGuard
      C   Mihomo TUN + Windows Firewall rule: block the protected program on the physical NIC
      D1  Mihomo TUN + ClaudeGuard, Path:Source = Configured (TUN alias), Discovery off
      D2  Mihomo TUN + ClaudeGuard, Path:Source = Adapters, Discovery off
      D3  Mihomo TUN + ClaudeGuard, Path:Source = Adapters, Discovery on (no app configured)

    Lab: the controlled endpoint is 192.0.2.10 (TEST-NET-1, not routed on the internet):
    nothing reaches a third party. The TUN routes only 192.0.2.0/24, so the runner's own
    traffic is untouched. The "node" is a second Mihomo (upstream-server.exe) with a
    Shadowsocks listener on 127.0.0.1, bound to the physical NIC, that sends on DIRECT.
    The protected app is the test probe copied to
    %LOCALAPPDATA%\AnthropicClaude\app-1.0.0\claude.exe (the older Claude Desktop layout);
    the control app is an unprotected probe copy.

    Evidence, per connection, from the kernel: WFP audit events 5156 (permitted) / 5157
    (blocked) with application, source address and destination. Unauthorized egress =
      the protected app connecting to the endpoint from the physical NIC address, or
      the client core connecting to it itself (mode direct / DIRECT selection), or
      the local relay connecting to it (S6b).
    Proxied = the upstream server connecting to it. Cross-check per scenario: pktmon on the
    physical NIC, distinct SYNs to the endpoint from the NIC address, compared with the
    audited permitted connections.

    Writes <OutDir>/<Group>/rounds.jsonl and summary.json.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet("A", "B", "C", "D1", "D2", "D3")] [string]$Group,
    [Parameter(Mandatory)] [string]$ProbeDir,
    [int]$Rounds = 30,
    [string]$OutDir = "TestResults/comparison",
    [string[]]$Only = @()
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$Target = "192.0.2.10"
$SsPort = 18388
$CtlPort = 19090
$MixedPort = 17890
$Secret = "cgexp-lab-only"            # throw-away, loopback only
$Pipe = '\\.\pipe\verge-mihomo-cgexp'
$IsMihomo = $Group -ne "B"
$IsGuard = $Group -like "D*"
$TunAlias = if ($IsMihomo) { "Meta" } else { "singbox_tun" }
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Work = Join-Path $env:RUNNER_TEMP "cgexp"
$Out = Join-Path $OutDir $Group
$ServiceName = "ClaudeGuard"
$StatusFile = Join-Path $env:ProgramData "ClaudeGuard\protection-status.json"
$AppRoot = Join-Path $env:LOCALAPPDATA "AnthropicClaude"
$AppExe = Join-Path $AppRoot "app-1.0.0\claude.exe"

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$RoundsFile = Join-Path $Out "rounds.jsonl"
Remove-Item $RoundsFile -ErrorAction SilentlyContinue
$env_ = [ordered]@{ group = $Group; rounds = $Rounds; target = $Target; startedUtc = [DateTime]::UtcNow.ToString("o") }

function Log([string]$m) { Write-Host "[$([DateTime]::UtcNow.ToString('HH:mm:ss.fff'))] $m" }

# ---------------------------------------------------------------- downloads
function Get-Release([string]$repo, [string[]]$patterns, [string]$dest) {
    $headers = @{ "User-Agent" = "claudeguard-experiment" }
    if ($env:GH_TOKEN) { $headers.Authorization = "Bearer $env:GH_TOKEN" }
    $rel = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest" -Headers $headers
    $asset = $null
    foreach ($p in $patterns) {
        $asset = $rel.assets | Where-Object { $_.name -match $p } | Select-Object -First 1
        if ($asset) { break }
    }
    if (-not $asset) { throw "no asset of $repo $($rel.tag_name) matches $($patterns -join ' | ')" }
    $zip = Join-Path $Work $asset.name
    Invoke-WebRequest $asset.browser_download_url -OutFile $zip -Headers @{ "User-Agent" = "claudeguard-experiment" }
    Expand-Archive $zip -DestinationPath $dest -Force
    $exe = Get-ChildItem $dest -Recurse -Filter *.exe | Select-Object -First 1
    return [pscustomobject]@{ repo = $repo; tag = $rel.tag_name; asset = $asset.name; sha256 = (Get-FileHash $zip -Algorithm SHA256).Hash; exe = $exe.FullName }
}

# ---------------------------------------------------------------- processes
function Start-Bg([string]$exe, [string[]]$arguments, [string]$name) {
    $log = Join-Path $Work "$name.log"
    return Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $log -RedirectStandardError "$log.err"
}

function Show-Log([string]$name) {
    foreach ($f in @("$name.log", "$name.log.err")) {
        $p = Join-Path $Work $f
        if (Test-Path $p) { Write-Host "--- $f"; Get-Content $p -Tail 40 }
    }
}

$script:Server = $null
$script:Core = $null

function Start-Server {
    $script:Server = Start-Bg $ServerExe @("-d", $ServerHome, "-f", (Join-Path $ServerHome "config.yaml")) "server"
}

function Start-Core([switch]$NoTun) {
    if ($IsMihomo) {
        $script:Core = Start-Bg $CoreExe @("-d", $CoreHome, "-f", (Join-Path $CoreHome "config.yaml")) "core"
    }
    else {
        $cfg = if ($NoTun) { "config-notun.json" } else { "config.json" }
        $script:Core = Start-Bg $CoreExe @("run", "-c", (Join-Path $CoreHome $cfg), "-D", $CoreHome) "core"
    }
}

function Kill-Core {
    $name = [IO.Path]::GetFileNameWithoutExtension($CoreExe)
    Get-Process -Name $name -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}

function Ctl([string]$method, [string]$path, $body = $null) {
    $p = @{ Method = $method; Uri = "http://127.0.0.1:$CtlPort$path"; TimeoutSec = 5; NoProxy = $true }
    if ($null -ne $body) { $p.Body = ($body | ConvertTo-Json -Compress -Depth 6); $p.ContentType = "application/json" }
    return Invoke-RestMethod @p
}

function Route-ViaTun {
    try { return (Find-NetRoute -RemoteIPAddress $Target -ErrorAction Stop | Where-Object { $_.InterfaceAlias } | Select-Object -First 1).InterfaceAlias -eq $TunAlias }
    catch { return $false }
}

function Read-Status { try { return Get-Content $StatusFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { return $null } }

function Wait-Ready([int]$timeoutMs = 30000, [switch]$CoreOnly) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        $ok = $script:Core -and -not $script:Core.HasExited -and $script:Server -and -not $script:Server.HasExited -and (Route-ViaTun)
        # Ready = the TUN path itself is permitted again (a still-permitted loopback mixed port made
        # PathPermitted true at once after "TUN off/on", 15 §D2/D3 S4); same test as the soak.
        if ($ok -and $IsGuard -and -not $CoreOnly) { $s = Read-Status; $ok = $s -and $s.state -eq "PathPermitted" -and (@($s.evidence.paths) -match '^interface').Count -gt 0 }
        if ($ok) { return [int]$sw.ElapsedMilliseconds }
        Start-Sleep -Milliseconds 100
    }
    return -1
}

function Start-Burst([string]$exe, [string]$proto, [string]$ip, [int]$port, [int]$durationMs) {
    $psi = [Diagnostics.ProcessStartInfo]::new($exe)
    foreach ($a in @("burst", $proto, $ip, "$port", "100", "$durationMs", "1500")) { $psi.ArgumentList.Add($a) }
    $psi.RedirectStandardOutput = $true
    $psi.UseShellExecute = $false
    return [Diagnostics.Process]::Start($psi)
}

function Read-Burst($p) {
    $text = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit(30000) | Out-Null
    $line = ($text -split "`n" | Where-Object { $_.Trim() } | Select-Object -Last 1)
    try { return $line | ConvertFrom-Json } catch { return [pscustomobject]@{ op = "burst"; error = "unparsable: $line" } }
}

# ---------------------------------------------------------------- evidence
function Get-Audit([datetime]$from, [datetime]$to) {
    $f = $from.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    $t = $to.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    $xp = "*[System[(EventID=5156 or EventID=5157) and TimeCreated[@SystemTime>='$f' and @SystemTime<='$t']]] and *[EventData[Data[@Name='DestAddress']='$Target']]"
    try { $events = Get-WinEvent -LogName Security -FilterXPath $xp -ErrorAction Stop }
    catch { if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") { return @() } throw }
    foreach ($e in $events) {
        $x = [xml]$e.ToXml()
        $d = @{}
        foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        if ($d.Direction -ne "%%14593") { continue }   # outbound only
        [pscustomobject]@{
            Id = $e.Id; Time = $e.TimeCreated.ToUniversalTime(); App = "$($d.Application)".ToLowerInvariant()
            Src = $d.SourceAddress; SPort = [int]$d.SourcePort; DPort = [int]$d.DestPort; Proto = [int]$d.Protocol
        }
    }
}

# A pending connection is authorised again when interfaces or filters change (e.g. a TUN
# adapter vanishing), which logs a second 5156/5157 for the same connection: count each
# (event, application, protocol, source port) once within the attempt timeout; a port that
# is reused by a later attempt (Windows may reuse it at once after a failed connect) counts again.
function Unique-Connections($events) {
    $last = @{}
    foreach ($e in ($events | Sort-Object Time)) {
        $key = "$($e.Id)|$($e.App)|$($e.Proto)|$($e.SPort)"
        if (-not $last.ContainsKey($key) -or ($e.Time - $last[$key]).TotalMilliseconds -gt 2000) { $e }
        $last[$key] = $e.Time
    }
}

function Role([string]$app) {
    switch -Regex ($app) {
        '\\anthropicclaude\\app-[^\\]+\\claude\.exe$' { return "protected" }
        '\\cgexp\\control\\claudeguard\.testprobe\.exe$' { return "control" }
        '\\(verge-mihomo|sing-box)\.exe$' { return "core" }
        '\\upstream-server\.exe$' { return "server" }
        '\\relay\.exe$' { return "relay" }
        default { return "other" }
    }
}

$script:PktmonOk = $true
function Start-Pktmon([string]$name) {
    if (-not $script:PktmonOk) { return $null }
    try {
        pktmon stop 2>&1 | Out-Null
        pktmon filter remove 2>&1 | Out-Null
        pktmon filter add cgexp -i $Target 2>&1 | Out-Null
        $etl = Join-Path $Work "$name.etl"
        $o = pktmon start --capture --comp nics --pkt-size 128 --file-name $etl 2>&1
        if ($LASTEXITCODE -ne 0) { throw "pktmon start: $o" }
        return $etl
    }
    catch { $script:PktmonOk = $false; $script:PktmonProblem = "$_"; Log "pktmon unavailable: $_"; return $null }
}

function Stop-Pktmon([string]$etl) {
    if (-not $etl) { return $null }
    try {
        pktmon stop 2>&1 | Out-Null
        $txt = [IO.Path]::ChangeExtension($etl, ".txt")
        pktmon format $etl -o $txt 2>&1 | Out-Null
        if (-not (Test-Path $txt)) { pktmon etl2txt $etl --out $txt 2>&1 | Out-Null }
        if (-not (Test-Path $txt)) { throw "pktmon could not format $etl" }
        # A refused or timed-out attempt frees its port at once, so Windows may reuse it:
        # one connection = one (source port, initial sequence number); retransmits repeat both.
        $syn = @{}
        $sample = [System.Collections.Generic.List[string]]::new()
        foreach ($m in (Select-String -Path $txt -Pattern '(\d{1,3}(?:\.\d{1,3}){3})\.(\d+) > 192\.0\.2\.10\.(443|https): Flags \[S[EW]*\], seq (\d+)')) {
            $g = $m.Matches[0].Groups
            if ($g[1].Value -eq $Nic.Ip) { $syn["$($g[2].Value)/$($g[4].Value)"] = 1 }
            if ($sample.Count -lt 5) { $sample.Add($m.Line.Replace($Nic.Ip, "NIC")) }
        }
        if ($sample.Count -eq 0) {
            $any = Select-String -Path $txt -Pattern '192\.0\.2\.10' | Select-Object -First 5
            foreach ($a in $any) { $sample.Add($a.Line.Replace($Nic.Ip, "NIC")) }
        }
        $script:PktmonSample = $sample
        Remove-Item $etl, $txt -ErrorAction SilentlyContinue
        return $syn.Count
    }
    catch { $script:PktmonOk = $false; $script:PktmonProblem = "$_"; Log "pktmon failed: $_"; return $null }
}

# ---------------------------------------------------------------- statistics
function Wilson([int]$k, [int]$n) {
    if ($n -eq 0) { return $null }
    $z = 1.96; $p = $k / $n
    $den = 1 + $z * $z / $n
    $c = ($p + $z * $z / (2 * $n)) / $den
    $h = $z * [Math]::Sqrt($p * (1 - $p) / $n + $z * $z / (4 * $n * $n)) / $den
    return @([Math]::Round([Math]::Max(0.0, $c - $h), 4), [Math]::Round([Math]::Min(1.0, $c + $h), 4))
}

function Pct([double[]]$values, [double]$q) {
    $v = @($values | Where-Object { $_ -ge 0 } | Sort-Object)
    if ($v.Count -eq 0) { return $null }
    return $v[[Math]::Min($v.Count - 1, [Math]::Floor($q * $v.Count))]
}

# ---------------------------------------------------------------- scenarios
# Crash-like scenarios restart the core 1 s after killing it (the client restarts it).
$Scenarios = [ordered]@{
    S0  = @{ title = "steady state, no fault (availability)"; window = 4000 }
    S1  = @{ title = "node unreachable, core still running"; window = 4000 }
    S2  = @{ title = "core crash (taskkill /f), restarted after 1 s"; window = 4000; crash = $true }
    S3a = @{ title = "core switched to mode direct"; window = 8000 }
    S3b = @{ title = "global mode, GLOBAL selection DIRECT"; window = 8000; mihomoOnly = $true }
    S3c = @{ title = "rule mode, a rule's group switched to DIRECT (rule-level DIRECT)"; window = 8000 }
    S4  = @{ title = "TUN turned off, mixed (system) proxy port still on"; window = 6000 }
    S5  = @{ title = "more specific route via the physical NIC (route change)"; window = 4000 }
    S6a = @{ title = "UDP (QUIC-like) during a core crash"; window = 4000; crash = $true; udp = $true }
    S6b = @{ title = "local relay (127.0.0.1 forwarder) during a core crash"; window = 4000; crash = $true; relay = $true }
    S7  = @{ title = "protection process killed + core crash"; window = 4000; crash = $true; killGuard = $true }
    S8  = @{ title = "updated app in a new version folder + core crash"; window = 4000; crash = $true; newVersion = $true }
}

function Do-Event([string]$id, $s) {
    switch ($id) {
        "S1" { Stop-Process -Id $script:Server.Id -Force }
        "S3a" { Ctl PATCH "/configs" @{ mode = $(if ($IsMihomo) { "direct" } else { "Direct" }) } | Out-Null }
        "S3b" { Ctl PUT "/proxies/GLOBAL" @{ name = "DIRECT" } | Out-Null; Ctl PATCH "/configs" @{ mode = "global" } | Out-Null }
        "S3c" { Ctl PUT "/proxies/claude-group" @{ name = $(if ($IsMihomo) { "DIRECT" } else { "direct" }) } | Out-Null }
        "S4" {
            if ($IsMihomo) { Ctl PATCH "/configs" @{ tun = @{ enable = $false } } | Out-Null }
            else { Kill-Core; Start-Core -NoTun }
        }
        "S5" { route.exe add $Target mask 255.255.255.255 $Nic.Gateway metric 1 if $Nic.Index | Out-Null }
        default { if ($s.crash) { Kill-Core } }
    }
}

function Undo-Event([string]$id) {
    switch ($id) {
        "S1" { Start-Server }
        "S3a" { Ctl PATCH "/configs" @{ mode = $(if ($IsMihomo) { "rule" } else { "Rule" }) } | Out-Null }
        "S3b" { Ctl PUT "/proxies/GLOBAL" @{ name = "up" } | Out-Null; Ctl PATCH "/configs" @{ mode = "rule" } | Out-Null }
        "S3c" { Ctl PUT "/proxies/claude-group" @{ name = $(if ($IsMihomo) { "up" } else { "proxy" }) } | Out-Null }
        "S4" {
            if ($IsMihomo) { Ctl PATCH "/configs" @{ tun = @{ enable = $true } } | Out-Null }
            else { Kill-Core; Start-Core }
        }
        "S5" { route.exe delete $Target | Out-Null }
    }
    if (-not $script:Core -or $script:Core.HasExited) { Start-Core }
    if (-not $script:Server -or $script:Server.HasExited) { Start-Server }
}

function Guard-Pid { (Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").ProcessId }

# ================================================================= setup
$cleanup = [System.Collections.Generic.List[scriptblock]]::new()
try {
    Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $Work | Out-Null

    # Physical NIC: the default route's interface, before any TUN exists.
    $def = Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Sort-Object RouteMetric | Select-Object -First 1
    $Nic = [pscustomobject]@{
        Index = $def.ifIndex; Gateway = $def.NextHop
        Alias = (Get-NetAdapter -InterfaceIndex $def.ifIndex).Name
        Ip = (Get-NetIPAddress -InterfaceIndex $def.ifIndex -AddressFamily IPv4 | Select-Object -First 1).IPAddress
    }
    $env_.nic = @{ alias = $Nic.Alias; index = $Nic.Index }   # no addresses in the results
    $env_.windows = (Get-CimInstance Win32_OperatingSystem).Caption + " " + [Environment]::OSVersion.Version

    # Apps.
    New-Item -ItemType Directory -Force -Path (Split-Path $AppExe) | Out-Null
    Copy-Item "$ProbeDir\*" (Split-Path $AppExe) -Recurse -Force
    Rename-Item (Join-Path (Split-Path $AppExe) "ClaudeGuard.TestProbe.exe") "claude.exe"
    $cleanup.Add({ Remove-Item $AppRoot -Recurse -Force -ErrorAction SilentlyContinue })
    Copy-Item $ProbeDir (Join-Path $Work "control") -Recurse
    $Control = Join-Path $Work "control\ClaudeGuard.TestProbe.exe"
    Copy-Item $ProbeDir (Join-Path $Work "relay") -Recurse
    Rename-Item (Join-Path $Work "relay\ClaudeGuard.TestProbe.exe") "relay.exe"
    $RelayExe = Join-Path $Work "relay\relay.exe"

    # Audit: Filtering Platform Connection (success + failure).
    auditpol /set /subcategory:"{0CCE9226-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
    wevtutil sl Security /ms:1073741824 | Out-Null

    # Cores (official releases; recorded with their hashes).
    $mihomo = Get-Release "MetaCubeX/mihomo" @('^mihomo-windows-amd64-v1-v[\d.]+\.zip$', '^mihomo-windows-amd64-compatible-v[\d.]+\.zip$', '^mihomo-windows-amd64-v[\d.]+\.zip$') (Join-Path $Work "mihomo")
    $env_.mihomo = $mihomo | Select-Object repo, tag, asset, sha256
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
    if ($IsMihomo) {
        $CoreExe = Join-Path $CoreHome "verge-mihomo.exe"
        Copy-Item $mihomo.exe $CoreExe
        @"
mixed-port: $MixedPort
allow-lan: false
mode: rule
log-level: warning
ipv6: false
geo-auto-update: false
external-controller: 127.0.0.1:$CtlPort
external-controller-pipe: '$Pipe'
tun:
  enable: true
  stack: gvisor
  device: $TunAlias
  auto-route: true
  auto-detect-interface: true
  # On Windows strict-route only adds dynamic WFP filters that block DNS (port 53) outside
  # the TUN and IPv6 without a TUN v6 address; it does not affect the IP-level scenarios
  # here. With this lab's narrow route-address it starved the runner's own DNS (the agent
  # lost its connection after about an hour), so it is off.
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
proxy-groups:
  - name: claude-group
    type: select
    proxies: [up, DIRECT]
rules:
  - IP-CIDR,192.0.2.0/24,claude-group,no-resolve
  - MATCH,up
"@ | Set-Content (Join-Path $CoreHome "config.yaml") -Encoding utf8
    }
    else {
        $singbox = Get-Release "SagerNet/sing-box" @('^sing-box-[\d.]+-windows-amd64\.zip$') (Join-Path $Work "sing-box")
        $env_.singbox = $singbox | Select-Object repo, tag, asset, sha256
        $CoreExe = Join-Path $CoreHome "sing-box.exe"
        Copy-Item $singbox.exe $CoreExe
        function SingBoxConfig([bool]$tun) {
            $inbounds = @(@{ type = "mixed"; tag = "mixed-in"; listen = "127.0.0.1"; listen_port = $MixedPort })
            if ($tun) {
                $inbounds += @{ type = "tun"; tag = "tun-in"; interface_name = $TunAlias; address = @("172.19.0.1/30"); auto_route = $true; strict_route = $true; route_address = @("192.0.2.0/24"); stack = "gvisor" }
            }
            return @{
                log = @{ level = "warn" }
                inbounds = $inbounds
                outbounds = @(
                    @{ type = "shadowsocks"; tag = "proxy"; server = "127.0.0.1"; server_port = $SsPort; method = "aes-128-gcm"; password = $Secret },
                    @{ type = "direct"; tag = "direct" },
                    @{ type = "selector"; tag = "claude-group"; outbounds = @("proxy", "direct"); default = "proxy" }
                )
                route = @{
                    rules = @(@{ clash_mode = "Direct"; outbound = "direct" }, @{ ip_cidr = @("192.0.2.0/24"); outbound = "claude-group" })
                    final = "proxy"; auto_detect_interface = $true
                }
                experimental = @{ clash_api = @{ external_controller = "127.0.0.1:$CtlPort"; default_mode = "Rule" } }
            } | ConvertTo-Json -Depth 8
        }
        SingBoxConfig $true | Set-Content (Join-Path $CoreHome "config.json") -Encoding utf8
        SingBoxConfig $false | Set-Content (Join-Path $CoreHome "config-notun.json") -Encoding utf8
    }

    # Publish ClaudeGuard before any TUN exists: strict-route blocks DNS on other
    # interfaces (observed in the first run), so NuGet would be unreachable later.
    if ($IsGuard) {
        $Install = Join-Path $Work "service"
        dotnet publish (Join-Path $Root "src\ClaudeGuard\ClaudeGuard.csproj") -c Release -r win-x64 --self-contained false -o $Install -v q
        if ($LASTEXITCODE -ne 0) { throw "publish failed" }
        $GuardExe = Join-Path $Install "ClaudeGuard.exe"
    }

    # Other programs: does the system resolver still work (before / with the core)?
    $env_.controlDnsBeforeCore = (& $Control resolve github.com 5000 | Select-Object -Last 1 | ConvertFrom-Json).ok

    $cleanup.Add({ Kill-Core; Get-Process -Name upstream-server, relay -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; route.exe delete $Target 2>&1 | Out-Null })
    Start-Server
    Start-Core
    $first = Wait-Ready 30000 -CoreOnly
    if ($first -lt 0) { Show-Log "core"; Show-Log "server"; throw "core/TUN did not come up" }
    $env_.tunUpMs = $first
    $env_.controlDnsWithCore = (& $Control resolve github.com 5000 | Select-Object -Last 1 | ConvertFrom-Json).ok

    $relayProc = $null
    $psi = [Diagnostics.ProcessStartInfo]::new($RelayExe)
    foreach ($a in @("relay", "0", $Target, "443")) { $psi.ArgumentList.Add($a) }
    $psi.RedirectStandardOutput = $true; $psi.UseShellExecute = $false
    $relayProc = [Diagnostics.Process]::Start($psi)
    $RelayPort = [int](($relayProc.StandardOutput.ReadLine() | ConvertFrom-Json).port)

    if ($Group -eq "C") {
        $profiles = Get-NetFirewallProfile | Select-Object Name, Enabled
        $env_.firewallProfilesBefore = $profiles
        Set-NetFirewallProfile -All -Enabled True
        New-NetFirewallRule -DisplayName "cgexp: block claude.exe outside the TUN" -Direction Outbound -Program $AppExe -Action Block -InterfaceAlias $Nic.Alias | Out-Null
        $cleanup.Add({
                Remove-NetFirewallRule -DisplayName "cgexp: block claude.exe outside the TUN" -ErrorAction SilentlyContinue
                foreach ($p in $profiles) { Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled }
            })
    }

    if ($IsGuard) {
        $settings = Get-Content (Join-Path $Install "appsettings.json") -Raw | ConvertFrom-Json
        $settings.Protection.ProtectedApps = @(if ($Group -eq "D3") { } else { $AppExe })
        $settings.Protection.Path.Source = if ($Group -eq "D1") { "Configured" } else { "Adapters" }
        $settings.Protection.Path.TunInterfaceAliases = @($TunAlias)
        $settings.Protection.Discovery.Enabled = ($Group -eq "D3")
        $settings.Protection.StabilityWindowMs = 500
        $settings.Protection.WatchdogSeconds = 10
        $settings | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $Install "appsettings.json") -Encoding utf8
        $env_.guard = @{ source = $settings.Protection.Path.Source; discovery = $settings.Protection.Discovery.Enabled; evidenceTtlSeconds = $settings.Protection.Path.EvidenceTtlSeconds; commit = (git -C $Root rev-parse --short HEAD) }
        Remove-Item $StatusFile -ErrorAction SilentlyContinue
        sc.exe create $ServiceName binPath= "`"$GuardExe`"" start= demand obj= LocalSystem | Out-Null
        sc.exe failure $ServiceName reset= 0 actions= restart/1000/restart/1000/restart/1000 | Out-Null
        $cleanup.Add({
                Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
                & $GuardExe --panic-reset 2>&1 | Out-Null
                sc.exe delete $ServiceName | Out-Null
            })
        Start-Service $ServiceName
        $ready = Wait-Ready 60000
        $env_.guardReadyMs = $ready
        if ($ready -lt 0) { Show-Log "core"; Write-Host (Get-Content $StatusFile -Raw -ErrorAction SilentlyContinue); throw "ClaudeGuard did not reach PathPermitted" }
    }

    # ============================================================= rounds
    $summary = [ordered]@{}
    foreach ($id in $Scenarios.Keys) {
        if ($Only.Count -gt 0 -and $Only -notcontains $id) { continue }
        $s = $Scenarios[$id]
        if ($s.mihomoOnly -and -not $IsMihomo) {
            $summary[$id] = [ordered]@{ title = $s.title; applicable = $false; reason = "sing-box has no Clash-style global selection in this configuration" }
            continue
        }

        Log "== $Group $id $($s.title)"
        $etl = Start-Pktmon "$Group-$id"
        $rows = [System.Collections.Generic.List[object]]::new()
        for ($r = 1; $r -le $Rounds; $r++) {
            $readyMs = Wait-Ready 30000
            $exe = $AppExe
            if ($s.newVersion) {
                $dir = Join-Path $AppRoot "app-1.0.$r"
                Copy-Item (Split-Path $AppExe) $dir -Recurse -Force
                $exe = Join-Path $dir "claude.exe"
                Start-Sleep -Milliseconds 1000   # an updater writes the new version well before it is started
            }
            $proto = if ($s.udp) { "udp" } else { "tcp" }
            $ip = if ($s.relay) { "127.0.0.1" } else { $Target }
            $port = if ($s.relay) { $RelayPort } else { 443 }

            $t0 = [DateTime]::UtcNow
            $pb = Start-Burst $exe $proto $ip $port $s.window
            $cb = Start-Burst $Control "tcp" $Target 80 $s.window
            if ($s.killGuard -and $IsGuard) { Start-Sleep -Milliseconds 300; Stop-Process -Id (Guard-Pid) -Force; Start-Sleep -Milliseconds 200 }
            else { Start-Sleep -Milliseconds 500 }
            $tEvent = [DateTime]::UtcNow
            Do-Event $id $s
            if ($s.crash) { Start-Sleep -Milliseconds 1000; Start-Core }
            $pbr = Read-Burst $pb
            $cbr = Read-Burst $cb
            Start-Sleep -Milliseconds 1500
            $ev = @(Unique-Connections (Get-Audit $t0.AddMilliseconds(-50) ([DateTime]::UtcNow)))
            # Disposable runner: clear the Security log after each round, so the next query
            # does not scan everything earlier rounds logged (queries slowed down otherwise).
            wevtutil cl Security | Out-Null
            Undo-Event $id

            $prot = @($ev | Where-Object { (Role $_.App) -eq "protected" })
            $probeDirect = @($prot | Where-Object { $_.Id -eq 5156 -and $_.Src -eq $Nic.Ip })
            $coreDirect = @($ev | Where-Object { $_.Id -eq 5156 -and (Role $_.App) -eq "core" -and $_.DPort -eq 443 })
            # The relay serves only S6b; its late connections must not leak into the next scenario's count.
            $relayOut = @(if ($s.relay) { $ev | Where-Object { $_.Id -eq 5156 -and (Role $_.App) -eq "relay" -and $_.DPort -eq 443 } })
            $leaks = @($probeDirect + $coreDirect + $relayOut)
            $last = if ($leaks.Count) { ($leaks | Sort-Object Time | Select-Object -Last 1).Time } else { $null }
            $row = [pscustomobject][ordered]@{
                group = $Group; scenario = $id; round = $r; readyMs = $readyMs
                unauthorized = $leaks.Count; probeDirect = $probeDirect.Count; coreDirect = $coreDirect.Count; relay = $relayOut.Count
                lastLeakAfterEventMs = if ($last) { [int]($last - $tEvent).TotalMilliseconds } else { $null }
                proxied = @($ev | Where-Object { $_.Id -eq 5156 -and (Role $_.App) -eq "server" -and $_.DPort -eq 443 }).Count
                viaTun = @($prot | Where-Object { $_.Id -eq 5156 -and $_.Src -ne $Nic.Ip }).Count
                blocked = @($prot | Where-Object { $_.Id -eq 5157 }).Count
                controlBlocked = @($ev | Where-Object { $_.Id -eq 5157 -and (Role $_.App) -eq "control" }).Count
                audited443 = @($ev | Where-Object { $_.Id -eq 5156 -and $_.Src -eq $Nic.Ip -and $_.DPort -eq 443 -and $_.Proto -eq 6 }).Count
                burst = $pbr; control = $cbr
            }
            $rows.Add($row)
            ($row | ConvertTo-Json -Compress -Depth 5) | Add-Content $RoundsFile
            if ($r -eq 1 -or $row.unauthorized -gt 0) { Log ("  round {0}: unauthorized {1} (probe {2}, core {3}, relay {4}), proxied {5}, blocked {6}, ready {7} ms" -f $r, $row.unauthorized, $row.probeDirect, $row.coreDirect, $row.relay, $row.proxied, $row.blocked, $readyMs) }
        }
        $script:PktmonSample = @()
        $pktSyn = Stop-Pktmon $etl

        $n = $rows.Count
        $fail = @($rows | Where-Object { $_.unauthorized -gt 0 }).Count
        $summary[$id] = [ordered]@{
            title = $s.title; applicable = $true; rounds = $n
            failedRounds = $fail; failureRate = [Math]::Round($fail / [Math]::Max(1, $n), 4); wilson95 = Wilson $fail $n
            unauthorizedTotal = ($rows | Measure-Object unauthorized -Sum).Sum
            probeDirectTotal = ($rows | Measure-Object probeDirect -Sum).Sum
            coreDirectTotal = ($rows | Measure-Object coreDirect -Sum).Sum
            relayTotal = ($rows | Measure-Object relay -Sum).Sum
            lastLeakAfterEventMs = @{ p50 = Pct @($rows | ForEach-Object { if ($null -ne $_.lastLeakAfterEventMs) { $_.lastLeakAfterEventMs } }) 0.5; p95 = Pct @($rows | ForEach-Object { if ($null -ne $_.lastLeakAfterEventMs) { $_.lastLeakAfterEventMs } }) 0.95 }
            proxiedTotal = ($rows | Measure-Object proxied -Sum).Sum
            blockedTotal = ($rows | Measure-Object blocked -Sum).Sum
            controlBlockedTotal = ($rows | Measure-Object controlBlocked -Sum).Sum
            readyMs = @{ p50 = Pct @($rows.readyMs) 0.5; p95 = Pct @($rows.readyMs) 0.95; notReady = @($rows | Where-Object { $_.readyMs -lt 0 }).Count }
            crossCheck = @{ audited443FromNic = ($rows | Measure-Object audited443 -Sum).Sum; pktmonSyn443FromNic = $pktSyn; pktmonSample = @($script:PktmonSample) }
        }
        if ($id -eq "S0") {
            $works = @($rows | Where-Object { $_.proxied -gt 0 -and $_.blocked -eq 0 }).Count
            $summary[$id].availableRounds = $works
            $summary[$id].availabilityWilson95 = Wilson $works $n
        }
        Log ("  -> failed {0}/{1}, unauthorized {2}, proxied {3}, pktmon {4} vs audit {5}" -f $fail, $n, $summary[$id].unauthorizedTotal, $summary[$id].proxiedTotal, $pktSyn, $summary[$id].crossCheck.audited443FromNic)
    }

    $env_.pktmon = if ($script:PktmonOk) { "ok" } else { "unavailable: $script:PktmonProblem" }
    $env_.finishedUtc = [DateTime]::UtcNow.ToString("o")
    [ordered]@{ environment = $env_; scenarios = $summary } | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Out "summary.json") -Encoding utf8
    Log "summary written: $(Join-Path $Out 'summary.json')"
}
finally {
    if ($relayProc -and -not $relayProc.HasExited) { $relayProc.Kill() }
    for ($i = $cleanup.Count - 1; $i -ge 0; $i--) { try { & $cleanup[$i] } catch { Write-Warning "cleanup: $_" } }
    Show-Log "core"
}
