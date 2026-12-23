#Requires -RunAsAdministrator
<#
.SYNOPSIS
    ClaudeGuard VM test kit (D-025 DNS leak scope, D-026 listener inventory).
    Windows PowerShell 5.1 or later. Does not modify Claude or the proxy clients (files, settings).

.DESCRIPTION
    Scenario "dns" (D-025): with the proxy state you set up beforehand (-Label), flushes
    the DNS cache, resolves a fixed list of names through the system resolver (the test
    probe, i.e. getaddrinfo / DNS Client service), and records:
      - who asked (DNS-Client operational log, caller process),
      - which interface and server class the DNS Client service used,
      - DNS packet counters per network adapter (pktmon, counters only, no packets),
      - which applications sent DNS themselves (WFP connection audit, port 53/853).
    Optionally (-ClaudeLaunch desktop) starts Claude Desktop to its sign-in screen, to see
    whether it resolves through the system or by itself. Claude is never signed in, and
    the kit refuses to launch it while any Claude process is already running.

    THIS KIT CHANGES SYSTEM STATE (DNS Client log, audit policy, pktmon, DNS cache
    flushes) and is meant for a disposable test VM only: it refuses to run without
    -ConfirmTestVm. On an everyday computer use `ClaudeGuard.exe --diagnose` (read-only).

    Scenario "listeners" (D-026): samples the listening TCP/UDP sockets of Claude's
    processes (and their child processes) every 2 s for -ListenMinutes, while you use
    Claude normally. Records protocol, port, local address class and process name.

    Privacy (task book, section C): only names on the whitelist below are recorded;
    every IP address is replaced by its class (loopback, private, fake-ip, public, ...);
    no packet contents, proxy configuration, subscription, credential, account data or
    browsing history is read. Logging settings changed for the run are restored.

.EXAMPLE
    .\Invoke-VmKit.ps1 -Scenario dns -Label clash-tun
.EXAMPLE
    .\Invoke-VmKit.ps1 -Scenario listeners -ListenMinutes 10
#>
[CmdletBinding()]
param(
    [ValidateSet("dns", "listeners", "all")] [string[]]$Scenario = @("all"),
    # Free text naming the proxy state you set up, e.g. none, clash-tun, v2rayn-singbox-tun,
    # v2rayn-xray-tun, v2rayn-xray-singbox, v2rayn-xray-tun-blockleak-dns.
    [string]$Label = "unlabelled",
    # "cli" (claude update) was removed: that command installs updates, it is not a check.
    [ValidateSet("none", "desktop")] [string]$ClaudeLaunch = "none",
    [int]$ListenMinutes = 5,
    [string[]]$ClaudeProcessNames = @("claude", "Claude"),
    # Default: .\results next to this script (set below: Windows PowerShell 5.1 has no
    # $PSScriptRoot in parameter defaults when run with -File).
    [string]$OutDir = "",
    [switch]$NoPackage,
    # Required: confirms this is a disposable test VM (see the description above).
    [switch]$ConfirmTestVm
)

$ErrorActionPreference = "Stop"
if (-not $ConfirmTestVm) {
    Write-Host "This kit changes system logging, audit and packet-monitor settings and flushes the DNS cache." -ForegroundColor Yellow
    Write-Host "Run it only in a disposable test VM, with -ConfirmTestVm. On an everyday computer use: ClaudeGuard.exe --diagnose" -ForegroundColor Yellow
    exit 2
}
$KitVersion = "0.2"
$KitRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $OutDir) { $OutDir = Join-Path $KitRoot "results" }
$Probe = Join-Path $KitRoot "bin\ClaudeGuard.TestProbe.exe"
$Names = @("api.anthropic.com", "claude.ai", "statsig.anthropic.com", "www.msftconnecttest.com")
$NameWhitelist = '(^|\.)(anthropic\.com|claude\.ai|claude\.com|msftconnecttest\.com)\.?$'
$ProxyProcessNames = @("verge-mihomo", "verge-mihomo-alpha", "mihomo", "clash-verge", "clash-verge-service", "v2rayN", "xray", "sing-box")
$DnsLog = "Microsoft-Windows-DNS-Client/Operational"
$AuditConnection = "{0CCE9226-69AE-11D9-BED3-505054503030}"   # Filtering Platform Connection
$Stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss")
$Run = Join-Path $OutDir "run-$Stamp"
New-Item -ItemType Directory -Path $Run -Force | Out-Null
$Result = [ordered]@{ kit = $KitVersion; label = $Label; utc = $Stamp; scenarios = $Scenario; notes = @() }

function Note([string]$text) { $script:Result.notes += $text; Write-Host "  $text" }

# --- Address classification (no raw addresses leave the machine) ----------------------
function Ip-Class([string]$ip) {
    $a = $null
    if (-not [System.Net.IPAddress]::TryParse(($ip -replace '%.*$', ''), [ref]$a)) { return "?" }
    if ([System.Net.IPAddress]::IsLoopback($a)) { return "loopback" }
    if ($a.AddressFamily -eq "InterNetwork") {
        $b = $a.GetAddressBytes()
        if ($b[0] -eq 0) { return "any-v4" }
        if ($b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168)) { return "private-v4" }
        if ($b[0] -eq 198 -and ($b[1] -eq 18 -or $b[1] -eq 19)) { return "fakeip-v4(198.18/15)" }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return "linklocal-v4" }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return "cgnat-v4" }
        return "public-v4"
    }
    if ($a.Equals([System.Net.IPAddress]::IPv6Any)) { return "any-v6" }
    if ($a.IsIPv6LinkLocal) { return "linklocal-v6" }
    $b = $a.GetAddressBytes()
    if (($b[0] -band 0xFE) -eq 0xFC) { return "ula-v6" }
    if ($a.IsIPv6SiteLocal) { return "sitelocal-v6" }
    return "public-v6"
}

# Replaces every text that parses as an IP address with its class; anything else
# (timestamps such as 12:34:56) is left as it is.
function Scrub([string]$text) {
    if (-not $text) { return $text }
    $evaluator = { param($m) $c = Ip-Class $m.Value; if ($c -eq "?") { $m.Value } else { "<$c>" } }
    $t = [regex]::Replace($text, '\b(\d{1,3}\.){3}\d{1,3}\b', $evaluator)
    return [regex]::Replace($t, '(?<![\w:])([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(%\d+)?(?![\w:])', $evaluator)
}

function Interfaces {
    $tunPattern = 'wintun|tun|mihomo|meta|clash|sing|xray|v2ray|wireguard|tap'
    Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object {
        $dns = @(Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | ForEach-Object { Ip-Class $_ })
        [ordered]@{
            index = $_.ifIndex; alias = $_.Name; status = "$($_.Status)"
            looksLikeTun = (($_.Name + " " + $_.InterfaceDescription) -match $tunPattern)
            dnsServerClasses = $dns
        }
    }
}

function Process-Names {
    $map = @{}
    Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $map[[int]$_.Id] = $_.ProcessName }
    return $map
}

# --- Settings we change for the run, restored afterwards ------------------------------
function Get-AuditSetting {
    $csv = auditpol /get /subcategory:$AuditConnection /r 2>$null | ConvertFrom-Csv
    return ($csv | Select-Object -First 1).'Inclusion Setting'
}

function Dns-Scenario {
    Write-Host "== DNS scenario ($Label)" -ForegroundColor Cyan
    $r = [ordered]@{}
    $r.interfaces = @(Interfaces)
    $r.proxyProcesses = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $ProxyProcessNames -contains $_.ProcessName } | ForEach-Object { $_.ProcessName } | Sort-Object -Unique)
    $r.nrptRules = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue).Count
    # Known DoH server templates (Windows ships several); a count, not whether DoH is in use.
    $r.dohServerTemplates = @(Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue).Count

    $logWasEnabled = (Get-WinEvent -ListLog $DnsLog).IsEnabled
    $auditWas = Get-AuditSetting
    $pids = @{}
    $ourFilters = $false; $ourSession = $false
    try {
        wevtutil sl $DnsLog /e:true | Out-Null
        auditpol /set /subcategory:$AuditConnection /success:enable /failure:enable | Out-Null
        # pktmon has no per-filter removal: touch it only when nobody else uses it.
        $existing = @(pktmon filter list 2>&1 | Where-Object { $_ -match '^\s*\d+\s+\S' }).Count
        if ($existing -gt 0) {
            Note "pktmon already has $existing filter(s): pktmon counters skipped, existing filters left alone"
        } else {
            pktmon filter add cg-dns -p 53 | Out-Null
            pktmon filter add cg-dot -p 853 | Out-Null
            $ourFilters = $true
            $pkt = pktmon start --capture --counters-only --comp nics 2>&1 | Out-String
            $r.pktmonStartExit = $LASTEXITCODE
            if ($LASTEXITCODE -eq 0) { $ourSession = $true } else { Note ("pktmon start failed ($LASTEXITCODE, a session may already be running; left alone): " + (Scrub $pkt).Trim()) }
        }
        $start = Get-Date
        Start-Sleep -Seconds 1

        $r.resolves = @()
        foreach ($name in $Names) {
            for ($i = 1; $i -le 3; $i++) {
                ipconfig /flushdns | Out-Null
                $p = Start-Process $Probe -ArgumentList "resolve", $name -NoNewWindow -PassThru -RedirectStandardOutput (Join-Path $Run "probe.out")
                $pids[[int]$p.Id] = "probe"
                $p.WaitForExit()
                $out = Get-Content (Join-Path $Run "probe.out") -Raw | ConvertFrom-Json
                $r.resolves += [ordered]@{ name = $name; attempt = $i; ok = $out.ok; addresses = $out.addresses; error = $out.socketError; ms = $out.ms }
            }
        }

        if ($ClaudeLaunch -eq "desktop") { $r.claudeDesktop = Launch-Desktop $pids }

        Start-Sleep -Seconds 2
        $end = Get-Date
        if ($ourSession) { $r.pktmonCounters = Scrub (pktmon counters 2>&1 | Out-String) }
    }
    finally {
        if ($ourSession) { pktmon stop | Out-Null }
        if ($ourFilters) { pktmon filter remove | Out-Null }   # only ours existed (checked above)
        if ($auditWas -notmatch "Success") { auditpol /set /subcategory:$AuditConnection /success:disable | Out-Null }
        if ($auditWas -notmatch "Failure") { auditpol /set /subcategory:$AuditConnection /failure:disable | Out-Null }
        if (-not $logWasEnabled) { wevtutil sl $DnsLog /e:false | Out-Null }
    }

    $procs = Process-Names
    foreach ($k in $pids.Keys) { $procs[$k] = $pids[$k] }

    # DNS Client events for whitelisted names only; all fields kept, addresses scrubbed.
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = $DnsLog; StartTime = $start; EndTime = $end.AddSeconds(1) } -ErrorAction SilentlyContinue)
    $r.dnsClientEventsTotal = $events.Count
    $r.dnsClientEvents = @()
    $schema = @{}
    foreach ($e in $events) {
        $xml = [xml]$e.ToXml()
        $data = [ordered]@{}
        foreach ($d in $xml.Event.EventData.Data) {
            if ($d.Name -match 'Blob') { continue }   # raw DNS packets: not kept
            $data[$d.Name] = Scrub ([string]$d.'#text')
        }
        $qn = $data["QueryName"]
        if (-not $qn -or $qn -notmatch $NameWhitelist) { continue }
        $sid = [string]$e.Id
        if (-not $schema.ContainsKey($sid)) { $schema[$sid] = @($data.Keys) }
        # The event is written by the DNS Client service; ClientPID is the process that asked.
        $callerPid = if ($data["ClientPID"]) { [int]$data["ClientPID"] } else { [int]$xml.Event.System.Execution.ProcessID }
        $caller = if ($procs.ContainsKey($callerPid)) { $procs[$callerPid] } else { "pid-exited" }
        $r.dnsClientEvents += [ordered]@{ id = $e.Id; t = $e.TimeCreated.ToString("HH:mm:ss.fff"); caller = $caller; data = $data }
    }
    $r.dnsClientEventSchema = $schema

    # WFP connection audit: who sent DNS / DoT packets themselves.
    $audit = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 5156, 5157; StartTime = $start; EndTime = $end.AddSeconds(1) } -ErrorAction SilentlyContinue)
    $r.wfpAuditEventsTotal = $audit.Count
    $senders = @{}
    foreach ($e in $audit) {
        $xml = [xml]$e.ToXml()
        $d = @{}
        foreach ($x in $xml.Event.EventData.Data) { $d[$x.Name] = [string]$x.'#text' }
        if ($d["DestPort"] -notin @("53", "853")) { continue }
        $app = Split-Path -Leaf ($d["Application"])
        $key = "{0}|{1}|{2}|{3}|{4}" -f $app, $(if ($e.Id -eq 5156) { "allowed" } else { "blocked" }), $d["DestPort"], (Ip-Class $d["DestAddress"]), $d["Protocol"]
        if ($senders.ContainsKey($key)) { $senders[$key]++ } else { $senders[$key] = 1 }
    }
    $r.dnsSenders = @($senders.Keys | Sort-Object | ForEach-Object { $p = $_ -split '\|'; [ordered]@{ application = $p[0]; verdict = $p[1]; port = $p[2]; destination = $p[3]; protocol = $p[4]; count = $senders[$_] } })

    # Verdict input: where the DNS Client service sent queries for whitelisted names
    # (event 3009: AdapterName = interface alias, DNSServerAddress already reduced to a class).
    $tunPattern = 'wintun|tun|mihomo|meta|clash|sing|xray|v2ray|wireguard|tap'
    $ipAliases = @{}
    Get-NetIPInterface -ErrorAction SilentlyContinue | ForEach-Object { $ipAliases[$_.InterfaceAlias] = [string]$_.ifIndex }
    $sends = @{}
    foreach ($e in @($r.dnsClientEvents | Where-Object { $_.id -eq 3009 })) {
        $alias = [string]$e.data["AdapterName"]
        $i = $r.interfaces | Where-Object { $_.alias -eq $alias -or ($ipAliases.ContainsKey($alias) -and [string]$_.index -eq $ipAliases[$alias]) } | Select-Object -First 1
        $tun = if ($i) { [bool]$i.looksLikeTun } else { $alias -match $tunPattern }
        $key = "{0}|{1}|{2}" -f $alias, $tun, $e.data["DNSServerAddress"]
        if ($sends.ContainsKey($key)) { $sends[$key]++ } else { $sends[$key] = 1 }
    }
    $sentVia = @($sends.Keys | Sort-Object | ForEach-Object { $p = $_ -split '\|'; [ordered]@{ adapter = $p[0]; looksLikeTun = ($p[1] -eq "True"); server = $p[2]; queries = $sends[$_] } })
    $r.summary = [ordered]@{
        systemResolverSentVia = $sentVia
        sentOutsideTun = @($sentVia | Where-Object { -not $_.looksLikeTun -and $_.server -notmatch 'loopback|fakeip' } | ForEach-Object { $_.queries } | Measure-Object -Sum).Sum
        sendersOnPort53 = @($r.dnsSenders | ForEach-Object { "$($_.application) $($_.verdict) -> $($_.destination)" })
        hint = "A leak is DNS for a whitelisted name leaving through a non-TUN adapter (sentOutsideTun > 0, cross-check pktmonCounters). Apps other than svchost.exe in sendersOnPort53 resolve by themselves."
    }
    return $r
}

function Find-ClaudeDesktop {
    $c = @(
        (Join-Path $env:LOCALAPPDATA "AnthropicClaude\claude.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Claude\Claude.exe")
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($c) { return $c }
    $pkg = Get-AppxPackage -Name "*Claude*" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($pkg) { return "shell:AppsFolder\$($pkg.PackageFamilyName)!Claude" }
    return $null
}

# Starts Claude Desktop (never signs in). Returns the ids of processes that existed before,
# so Stop-Desktop closes only the Claude processes this kit started.
function Start-Desktop {
    $exe = Find-ClaudeDesktop
    if (-not $exe) { Note "Claude Desktop not found: desktop launch skipped"; return $null }
    # Closing "new" Claude processes afterwards is only safe if none ran before.
    if (@(Get-Process -ErrorAction SilentlyContinue | Where-Object { $ClaudeProcessNames -contains $_.ProcessName }).Count -gt 0) {
        Note "Claude is already running: launch skipped (the kit only closes Claude processes it started itself)"
        return $null
    }
    $before = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    Start-Process $exe | Out-Null
    return ,$before
}

function Stop-Desktop($before, $pids) {
    $new = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $before -notcontains $_.Id -and $ClaudeProcessNames -contains $_.ProcessName })
    if ($pids) { foreach ($p in $new) { $pids[[int]$p.Id] = "Claude(desktop)" } }
    foreach ($p in $new) { $null = $p.CloseMainWindow() }
    Start-Sleep -Seconds 5
    foreach ($p in $new) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
    return $new.Count
}

function Launch-Desktop($pids) {
    Note "Starting Claude Desktop to its sign-in screen for 30 s (do NOT sign in)"
    $before = Start-Desktop
    if ($null -eq $before) { return @{ launched = $false } }
    Start-Sleep -Seconds 30
    $n = Stop-Desktop $before $pids
    return @{ launched = $true; processes = $n }
}

function Claude-ProcessTree {
    $all = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $roots = @($all | Where-Object { $ClaudeProcessNames -contains ($_.Name -replace '\.exe$', '') })
    $set = @{}
    foreach ($r in $roots) { $set[[int]$r.ProcessId] = $r.Name }
    $grew = $true
    while ($grew) {
        $grew = $false
        foreach ($p in $all) {
            if (-not $set.ContainsKey([int]$p.ProcessId) -and $set.ContainsKey([int]$p.ParentProcessId)) { $set[[int]$p.ProcessId] = $p.Name; $grew = $true }
        }
    }
    return $set
}

function Listener-Scenario {
    $desktopBefore = $null
    if ($ClaudeLaunch -eq "desktop") {
        Note "Starting Claude Desktop; leave it at the sign-in screen (do NOT sign in)"
        $desktopBefore = Start-Desktop
        Start-Sleep -Seconds 10
    }
    Write-Host "== Listener inventory for $ListenMinutes minute(s) (Claude must be running; do NOT sign in inside the VM)" -ForegroundColor Cyan
    $seen = @{}
    $deadline = (Get-Date).AddMinutes($ListenMinutes)
    $samples = 0
    while ((Get-Date) -lt $deadline) {
        $tree = Claude-ProcessTree
        if ($tree.Count -gt 0) {
            $rows = @()
            $rows += @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $tree.ContainsKey([int]$_.OwningProcess) } | ForEach-Object { [pscustomobject]@{ P = "tcp"; A = $_.LocalAddress; Port = $_.LocalPort; Pid = [int]$_.OwningProcess } })
            $rows += @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $tree.ContainsKey([int]$_.OwningProcess) } | ForEach-Object { [pscustomobject]@{ P = "udp"; A = $_.LocalAddress; Port = $_.LocalPort; Pid = [int]$_.OwningProcess } })
            foreach ($row in $rows) {
                $key = "{0}|{1}|{2}|{3}" -f $row.P, (Ip-Class $row.A), $row.Port, $tree[$row.Pid]
                if (-not $seen.ContainsKey($key)) { $seen[$key] = [ordered]@{ first = (Get-Date).ToString("HH:mm:ss"); samples = 0 } }
                $seen[$key].samples++
                $seen[$key].last = (Get-Date).ToString("HH:mm:ss")
            }
        }
        $samples++
        Start-Sleep -Seconds 2
    }
    if ($null -ne $desktopBefore) { $null = Stop-Desktop $desktopBefore $null }
    $list = @($seen.Keys | Sort-Object | ForEach-Object {
        $p = $_ -split '\|'
        [ordered]@{ protocol = $p[0]; address = $p[1]; port = [int]$p[2]; process = $p[3]; first = $seen[$_].first; last = $seen[$_].last; samples = $seen[$_].samples
            affectedByInboundBlock = ($p[1] -ne "loopback") }
    })
    return [ordered]@{ minutes = $ListenMinutes; samples = $samples; listeners = $list
        nonLoopback = @($list | Where-Object { $_.affectedByInboundBlock }).Count }
}

try {
    if (-not (Test-Path $Probe)) { throw "Test probe not found at $Probe" }
    $Result.os = (Get-CimInstance Win32_OperatingSystem | ForEach-Object { "$($_.Caption) $($_.Version)" })
    $Result.psVersion = "$($PSVersionTable.PSVersion)"
    if ($Scenario -contains "dns" -or $Scenario -contains "all") { $Result.dns = Dns-Scenario }
    if ($Scenario -contains "listeners" -or $Scenario -contains "all") { $Result.listeners = Listener-Scenario }
}
catch {
    $Result.error = Scrub "$_ at $($_.InvocationInfo.PositionMessage)"
    Write-Host "ERROR: $_" -ForegroundColor Red
}
finally {
    Remove-Item (Join-Path $Run "probe.out") -ErrorAction SilentlyContinue
    $json = Join-Path $Run "result.json"
    $Result | ConvertTo-Json -Depth 8 | Set-Content $json -Encoding UTF8
    Write-Host "Result: $json"
    if (-not $NoPackage) {
        $zip = Join-Path $OutDir "claudeguard-vmkit-$Label-$Stamp.zip"
        Compress-Archive -Path (Join-Path $Run "*") -DestinationPath $zip -Force
        Write-Host "Send back this file (review it first; it holds only the fields listed in README): $zip" -ForegroundColor Green
    }
}
