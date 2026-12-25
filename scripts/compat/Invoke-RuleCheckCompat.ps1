#Requires -RunAsAdministrator
<#
.SYNOPSIS
    CI only (disposable runner): does the optional rule check (Protection:Path:RuleCheck)
    read one real Mihomo or sing-box release correctly?

.DESCRIPTION
    Runs the official release binary of -Kind at -Tag ("latest" = newest release) as a
    client core with a mixed inbound on 127.0.0.1 and an unauthenticated controller on
    loopback (plus, for Mihomo versions that support it, a verge-mihomo named pipe as
    Clash Verge Rev configures it). A second instance of the same binary is the "node"
    (socks on 127.0.0.1). Rules: 127.0.0.2 -> an outbound named my-direct (type direct),
    127.0.0.4 -> the built-in DIRECT (Mihomo) / my-direct (sing-box), everything else ->
    the node (through a selector group on Mihomo).

    The protected app (the test probe copied as ...\AnthropicClaude\app-1.0.0\claude.exe)
    holds three tunnels through the mixed port: 127.0.0.2, 127.0.0.3 and 127.0.0.4. An
    unprotected copy holds two more (127.0.0.2, 127.0.0.3). Then
    "ClaudeGuard.exe --check-rules" (the service's code path) must report exactly
    3 protected connections: 2 DIRECT, 1 proxied, 0 unknown, and a rules fingerprint.

    Twice: process lookup in the core on (Mihomo find-process-mode always / sing-box
    find_process true: attribution by processPath) and off (attribution by the local
    socket). Only loopback addresses are used; nothing leaves the runner.
    Writes <OutDir>/compat-<kind>-<tag>.json.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet("mihomo", "sing-box")] [string]$Kind,
    [Parameter(Mandatory)] [string]$Tag,
    [Parameter(Mandatory)] [string]$ProbeDir,
    [string]$OutDir = "TestResults/compat",
    # Also run "ClaudeGuard.exe --measure-alloc" against the running core (footprint data).
    [switch]$MeasureAllocations
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$MixedPort = 17890
$NodePort = 17891
$ApiPort = 19090
$TargetPort = 19001
$Pipe = '\\.\pipe\verge-mihomo-compat'
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Work = Join-Path $env:RUNNER_TEMP "cgcompat-$Kind-$Tag"
New-Item -ItemType Directory -Force -Path $OutDir, $Work | Out-Null
$failures = [System.Collections.Generic.List[string]]::new()
$result = [ordered]@{ kind = $Kind; requestedTag = $Tag; startedUtc = [DateTime]::UtcNow.ToString("o"); modes = [ordered]@{} }

function Log([string]$m) { Write-Host "[$([DateTime]::UtcNow.ToString('HH:mm:ss.fff'))] $m" }

function Get-Release([string]$repo, [string]$tag, [string[]]$patterns, [string]$dest) {
    $headers = @{ "User-Agent" = "claudeguard-compat" }
    if ($env:GH_TOKEN) { $headers.Authorization = "Bearer $env:GH_TOKEN" }
    $url = if ($tag -eq "latest") { "https://api.github.com/repos/$repo/releases/latest" } else { "https://api.github.com/repos/$repo/releases/tags/$tag" }
    $rel = Invoke-RestMethod $url -Headers $headers
    $asset = $null
    foreach ($p in $patterns) { $asset = $rel.assets | Where-Object { $_.name -match $p } | Select-Object -First 1; if ($asset) { break } }
    if (-not $asset) { throw "no asset of $repo $($rel.tag_name) matches: $(($rel.assets | ForEach-Object name) -join ', ')" }
    $zip = Join-Path $Work $asset.name
    Invoke-WebRequest $asset.browser_download_url -OutFile $zip -Headers @{ "User-Agent" = "claudeguard-compat" }
    Expand-Archive $zip -DestinationPath $dest -Force
    $exe = Get-ChildItem $dest -Recurse -Filter *.exe | Select-Object -First 1
    return [pscustomobject]@{ repo = $repo; tag = $rel.tag_name; asset = $asset.name; sha256 = (Get-FileHash $zip -Algorithm SHA256).Hash; exe = $exe.FullName }
}

function Start-Bg([string]$exe, [string[]]$arguments, [string]$name) {
    $log = Join-Path $Work "$name.log"
    return Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $log -RedirectStandardError "$log.err"
}

function Wait-Port([int]$port, [int]$seconds = 20) {
    $deadline = [DateTime]::UtcNow.AddSeconds($seconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { return $true }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

function Wait-Line([string]$file, [string]$pattern, [int]$seconds = 20) {
    $deadline = [DateTime]::UtcNow.AddSeconds($seconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ((Test-Path $file) -and (Select-String -Path $file -Pattern $pattern -Quiet)) { return $true }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

function Check([string]$name, [bool]$ok, [string]$detail = "") {
    Log ("{0} {1} {2}" -f ($(if ($ok) { "PASS" } else { "FAIL" })), $name, $detail)
    if (-not $ok) { $failures.Add("$name $detail") }
}

# --- Binaries ---
if ($Kind -eq "mihomo") {
    $core = Get-Release "MetaCubeX/mihomo" $Tag @(
        '^(mihomo|clash\.meta)-windows-amd64-v1-v[\d.]+\.zip$',
        '^(mihomo|clash\.meta)-windows-amd64-compatible-v[\d.]+\.zip$',
        '^(mihomo|clash\.meta)-windows-amd64-v[\d.]+\.zip$') (Join-Path $Work "core")
    # As Clash Verge Rev names it (not needed by --check-rules, but realistic).
    $CoreExe = Join-Path $Work "core\verge-mihomo.exe"
    Copy-Item $core.exe $CoreExe -Force
}
else {
    $core = Get-Release "SagerNet/sing-box" $Tag @('^sing-box-[\d.]+-windows-amd64\.zip$') (Join-Path $Work "core")
    $CoreExe = $core.exe
}
$result.core = $core
Log "core: $($core.repo) $($core.tag) $($core.asset)"

$Install = Join-Path $Work "guard"
dotnet publish (Join-Path $Root "src\ClaudeGuard\ClaudeGuard.csproj") -c Release -r win-x64 --self-contained false -o $Install -v q
if ($LASTEXITCODE -ne 0) { throw "publish failed" }
$GuardExe = Join-Path $Install "ClaudeGuard.exe"

# The protected app (as the shipped discovery would find Claude Desktop) and an unprotected copy.
$AppDir = Join-Path $Work "apps\AnthropicClaude\app-1.0.0"
$OtherDir = Join-Path $Work "other"
foreach ($d in $AppDir, $OtherDir) { New-Item -ItemType Directory -Force -Path $d | Out-Null; Copy-Item (Join-Path $ProbeDir "*") $d -Recurse -Force }
$AppExe = Join-Path $AppDir "claude.exe"
Copy-Item (Join-Path $AppDir "ClaudeGuard.TestProbe.exe") $AppExe -Force
$OtherExe = Join-Path $OtherDir "ClaudeGuard.TestProbe.exe"

# --- Configs ---
$NodeHome = Join-Path $Work "node"; $ClientHome = Join-Path $Work "client"
New-Item -ItemType Directory -Force -Path $NodeHome, $ClientHome | Out-Null

function Write-Configs([bool]$findProcess) {
    if ($Kind -eq "mihomo") {
        @"
socks-port: $NodePort
bind-address: 127.0.0.1
allow-lan: false
mode: direct
log-level: warning
geo-auto-update: false
"@ | Set-Content (Join-Path $NodeHome "config.yaml") -Encoding utf8
        $fpm = if ($findProcess) { "always" } else { "off" }
        @"
mixed-port: $MixedPort
bind-address: 127.0.0.1
allow-lan: false
mode: rule
log-level: info
geo-auto-update: false
find-process-mode: $fpm
external-controller: 127.0.0.1:$ApiPort
external-controller-pipe: $Pipe
tun: { enable: false, strict-route: true, dns-hijack: [ "any:53" ] }
proxies:
  - { name: up, type: socks5, server: 127.0.0.1, port: $NodePort }
  - { name: my-direct, type: direct }
proxy-groups:
  - { name: G, type: select, proxies: [up] }
rules:
  - IP-CIDR,127.0.0.2/32,my-direct,no-resolve
  - IP-CIDR,127.0.0.4/32,DIRECT,no-resolve
  - MATCH,G
"@ | Set-Content (Join-Path $ClientHome "config.yaml") -Encoding utf8
    }
    else {
        @{
            log       = @{ level = "warn" }
            inbounds  = @(@{ type = "socks"; tag = "socks-in"; listen = "127.0.0.1"; listen_port = $NodePort })
            outbounds = @(@{ type = "direct"; tag = "direct" })
        } | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $NodeHome "config.json") -Encoding utf8
        @{
            log          = @{ level = "info" }
            inbounds     = @(@{ type = "mixed"; tag = "mixed-in"; listen = "127.0.0.1"; listen_port = $MixedPort })
            outbounds    = @(
                @{ type = "socks"; tag = "up"; server = "127.0.0.1"; server_port = $NodePort },
                @{ type = "direct"; tag = "my-direct" })
            route        = @{
                rules        = @(@{ ip_cidr = @("127.0.0.2/32", "127.0.0.4/32"); outbound = "my-direct" })
                final        = "up"
                find_process = $findProcess
            }
            experimental = @{ clash_api = @{ external_controller = "127.0.0.1:$ApiPort" } }
        } | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $ClientHome "config.json") -Encoding utf8
    }
}

function Start-Core([string]$homeDir, [string]$name) {
    $arguments = if ($Kind -eq "mihomo") { @("-d", $homeDir, "-f", (Join-Path $homeDir "config.yaml")) } else { @("run", "-c", (Join-Path $homeDir "config.json"), "-D", $homeDir) }
    return Start-Bg $CoreExe $arguments $name
}

function Invoke-Check([string[]]$controllerArgs, [string]$label) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $out = & $GuardExe --check-rules --app $AppExe @controllerArgs 2>&1 | Out-String
    $code = $LASTEXITCODE
    $sw.Stop()
    Set-Content (Join-Path $Work "check-$label.json") $out
    try { $json = $out | ConvertFrom-Json } catch { $json = $null }
    return [pscustomobject]@{ code = $code; json = $json; raw = $out; ms = $sw.ElapsedMilliseconds }
}

# Listener for all targets (unprotected copy; 0.0.0.0 accepts 127.0.0.2-4).
$listener = Start-Bg $OtherExe @("listen", "0.0.0.0", "$TargetPort") "targets"
if (-not (Wait-Port $TargetPort)) { throw "target listener did not start" }

try {
    foreach ($mode in @("process-lookup-on", "process-lookup-off")) {
        $find = $mode -eq "process-lookup-on"
        Log "=== $mode ==="
        Write-Configs $find
        $node = Start-Core $NodeHome "node-$mode"
        $client = Start-Core $ClientHome "client-$mode"
        $m = [ordered]@{}
        try {
            $up = (Wait-Port $NodePort) -and (Wait-Port $MixedPort) -and (Wait-Port $ApiPort)
            Check "$mode cores listen" $up ""
            if (-not $up) {
                $logs = Get-ChildItem $Work -Filter "*-$mode.log*" | ForEach-Object { "--- $($_.Name)`n" + (Get-Content $_.FullName -Raw) }
                throw "core did not start:`n$($logs -join "`n")"
            }

            $holdLog = Join-Path $Work "hold-app-$mode.log"
            $app = Start-Process -FilePath $AppExe -ArgumentList @("connect-hold", "$MixedPort", "90000", "127.0.0.2:$TargetPort", "127.0.0.3:$TargetPort", "127.0.0.4:$TargetPort") -PassThru -WindowStyle Hidden -RedirectStandardOutput $holdLog -RedirectStandardError "$holdLog.err"
            $other = Start-Process -FilePath $OtherExe -ArgumentList @("connect-hold", "$MixedPort", "90000", "127.0.0.2:$TargetPort", "127.0.0.3:$TargetPort") -PassThru -WindowStyle Hidden -RedirectStandardOutput "$holdLog.other" -RedirectStandardError "$holdLog.other.err"
            $held = (Wait-Line $holdLog '"op":"holding"') -and (Wait-Line "$holdLog.other" '"op":"holding"')
            Check "$mode tunnels open" ($held -and (Select-String -Path $holdLog, "$holdLog.other" -Pattern '"op":"holding","ok":true' -Quiet)) (Get-Content $holdLog -Raw)
            Start-Sleep -Seconds 1

            $checks = @(@{ label = "loopback"; args = @("--loopback", "$($client.Id):$ApiPort") })
            if ($Kind -eq "mihomo") {
                if (Test-Path $Pipe) { $checks += @{ label = "pipe"; args = @("--core-pid", "$($client.Id)") } }
                else { $m.pipe = "not offered by this version (external-controller-pipe)"; Log "pipe: not offered by $($core.tag)" }
            }

            foreach ($c in $checks) {
                $r = Invoke-Check $c.args "$mode-$($c.label)"
                $f = $r.json.rules
                $m[$c.label] = [ordered]@{ exit = $r.code; ms = $r.ms; controller = $r.json.controller; rules = $f; problem = $r.json.problem }
                $name = "$mode $($c.label)"
                Check "$name answered" ($null -ne $f -and -not $f.Problem) "exit $($r.code): $($r.raw)"
                if ($null -eq $f) { continue }
                Check "$name protected = 3" ($f.Protected -eq 3) "examined $($f.Examined) protected $($f.Protected)"
                Check "$name direct = 2" ($f.Direct -eq 2) "direct $($f.Direct)"
                Check "$name proxied = 1" ($f.Proxied -eq 1) "proxied $($f.Proxied)"
                Check "$name unknown = 0" ($f.Unknown -eq 0) "unknown $($f.Unknown)"
                Check "$name other app not counted" ($f.Examined -ge 5) "examined $($f.Examined)"
                Check "$name rules fingerprint" ([string]$f.RulesFingerprint -match '^[1-9]\d*:[0-9A-F]{16}$') "$($f.RulesFingerprint)"
                if ($find) {
                    # Informational on sing-box (its process lookup may fill processPath or not); required on Mihomo "always".
                    if ($Kind -eq "mihomo") { Check "$name attributed by processPath" ($f.ByPath -eq 3) "byPath $($f.ByPath) bySocket $($f.BySocket)" }
                }
                else {
                    Check "$name attributed by local socket" ($f.BySocket -eq 3 -and $f.ByPath -eq 0) "byPath $($f.ByPath) bySocket $($f.BySocket)"
                }
            }
            if (-not $find) {
                # User-specified core (Protection:Path:CustomCore) against the real core: permitted
                # through its own controller, refused through an endpoint another process serves.
                $customArgs = @("--observe-proxy", "--custom-core", $CoreExe, "--custom-port", "$MixedPort")
                $customs = @(@{ label = "custom-loopback"; controller = "127.0.0.1:$ApiPort"; expect = $true })
                if ($Kind -eq "mihomo" -and (Test-Path $Pipe)) { $customs += @{ label = "custom-pipe"; controller = "pipe:" + $Pipe.Substring('\\.\pipe\'.Length); expect = $true } }
                $customs += @{ label = "custom-wrong-endpoint"; controller = "127.0.0.1:$TargetPort"; expect = $false }
                foreach ($cc in $customs) {
                    $raw = & $GuardExe @customArgs --custom-controller $cc.controller 2>&1 | Out-String
                    Set-Content (Join-Path $Work "observe-$($cc.label).json") $raw
                    try { $obs = $raw | ConvertFrom-Json } catch { $obs = $null }
                    $notes = @($obs.decision.notes)
                    $permitted = @($notes | Where-Object { $_ -like "Custom core 'command line': loopback port $MixedPort permitted*" }).Count -gt 0
                    $m[$cc.label] = [ordered]@{ permitted = $permitted; paths = @($obs.decision.paths); problem = $obs.customCoreProblem; notes = @($notes | Where-Object { $_ -like "Custom core*" }) }
                    if ($cc.expect) {
                        Check "$($cc.label): proxy port permitted through the custom core's own controller" ($permitted -and (@($obs.decision.paths) -contains "loopback proxy port $MixedPort")) $raw
                        if ($Kind -eq "mihomo") {
                            # D-025: the DNS check reads tun.strict-route and tun.dns-hijack from /configs.
                            $ctl = @($obs.observations | Where-Object { $_.Client -eq "Custom" })[0].Controller
                            $m["$($cc.label)-dns"] = [ordered]@{ strictRoute = $ctl.TunStrictRoute; dnsHijack = $ctl.TunDnsHijack }
                            Check "$($cc.label): /configs reports tun strict-route and dns-hijack" ($ctl.TunStrictRoute -eq $true -and $ctl.TunDnsHijack -eq $true) ($ctl | ConvertTo-Json -Compress)
                        }
                    }
                    else {
                        Check "$($cc.label): refused when the controller endpoint is another process's" (-not $permitted -and (@($notes | Where-Object { $_ -like "Custom core 'command line'*controller not available*" }).Count -gt 0)) $raw
                    }
                }
            }
            if ($MeasureAllocations -and -not $find) {
                foreach ($gen0 in @("400000", "")) {
                    $env:DOTNET_GCgen0size = $gen0
                    $alloc = & $GuardExe --measure-alloc 100 --app $AppExe 2>&1 | Out-String
                    $label = if ($gen0) { "gen0-4MB" } else { "gen0-default" }
                    Set-Content (Join-Path $OutDir "alloc-$Kind-$Tag-$label.json") $alloc
                    Log "measure-alloc ($label):`n$alloc"
                }
                Remove-Item Env:\DOTNET_GCgen0size -ErrorAction SilentlyContinue
            }
        }
        finally {
            foreach ($p in @($app, $other, $client, $node)) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
            Start-Sleep -Seconds 1
        }
        $result.modes[$mode] = $m
    }
}
finally {
    if ($listener -and -not $listener.HasExited) { Stop-Process -Id $listener.Id -Force -ErrorAction SilentlyContinue }
    $result.failures = $failures
    $result.passed = $failures.Count -eq 0
    $file = Join-Path $OutDir ("compat-{0}-{1}.json" -f $Kind, $Tag)
    $result | ConvertTo-Json -Depth 10 | Set-Content $file -Encoding utf8
    Copy-Item (Join-Path $Work "*.log*") $OutDir -ErrorAction SilentlyContinue
    Copy-Item (Join-Path $Work "check-*.json") $OutDir -ErrorAction SilentlyContinue
    # Record what "latest" actually resolved to, so a regression names the release (canary).
    if ($env:GITHUB_STEP_SUMMARY) {
        $verdict = if ($failures.Count) { "**FAILED**: $($failures -join '; ')" } else { "passed" }
        "| $Kind | $Tag | $($core.tag) | ``$($core.sha256)`` | $verdict |" | Add-Content $env:GITHUB_STEP_SUMMARY
    }
}

if ($failures.Count) { throw "rule check compatibility failed for $Kind $Tag ($($core.tag)): $($failures -join '; ')" }
Log "rule check compatible with $Kind $($core.tag)"
