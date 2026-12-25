<#
.SYNOPSIS
    Proves at run time what `ClaudeGuard.exe --diagnose` (Host-Safe mode) promises:
    it changes nothing, sends nothing, starts nothing, and runs without elevation.

    Runs the mode as Administrator and as a fresh standard user, then checks:
      - global network settings (DNS servers, IPv6 bindings, firewall, NRPT) unchanged;
      - ClaudeGuard WFP objects, pktmon filters, log directory and event source unchanged;
      - the DNS cache was not flushed (an entry with a long TTL survives);
      - Windows auditing saw no network connection or bind by ClaudeGuard.exe and no
        process created by it. Positive controls (the test probe connecting, pwsh
        starting cmd) prove the audit would have caught either.
    Audit settings are restored afterwards; the test account and its profile are removed.
#>
param(
    [Parameter(Mandatory)] [string]$Exe,
    [Parameter(Mandatory)] [string]$Probe,
    [string]$OutDir = "TestResults/host-safe"
)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot/common.ps1"
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$Exe = (Resolve-Path $Exe).Path
$results = [ordered]@{}
$AuditWfp = "{0CCE9226-69AE-11D9-BED3-505054503030}"      # Filtering Platform Connection
$AuditProcess = "{0CCE922B-69AE-11D9-BED3-505054503030}"  # Process Creation
$User = "cg_hostsafe"

function Audit-Get([string]$sub) { (auditpol /get /subcategory:$sub /r | ConvertFrom-Csv | Select-Object -First 1).'Inclusion Setting' }
function Audit-Restore([string]$sub, [string]$was) {
    if ($was -notmatch "Success") { auditpol /set /subcategory:$sub /success:disable | Out-Null }
    if ($was -notmatch "Failure") { auditpol /set /subcategory:$sub /failure:disable | Out-Null }
}

function Snapshot {
    $logDir = Join-Path $env:ProgramData "ClaudeGuard\logs"
    [ordered]@{
        settings = Global-Settings
        wfpFilterKeys = @((ClaudeGuard-WfpObjects $OutDir).filterKeys)
        pktmonFilters = (pktmon filter list 2>&1 | Out-String).Trim()
        logFiles = if (Test-Path $logDir) { @(Get-ChildItem $logDir -File | ForEach-Object { "$($_.Name)|$($_.Length)" }) } else { "absent" }
        eventSource = Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\ClaudeGuard"
    }
}

function Events-Since([datetime]$since, [int[]]$ids) {
    @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = $ids; StartTime = $since } -ErrorAction SilentlyContinue | ForEach-Object {
        $d = @{}
        foreach ($x in ([xml]$_.ToXml()).Event.EventData.Data) { $d[$x.Name] = [string]$x.'#text' }
        [pscustomobject]@{ Id = $_.Id; Application = $d["Application"]; NewProcess = $d["NewProcessName"]; Parent = $d["ParentProcessName"] }
    })
}

$auditWfpWas = Audit-Get $AuditWfp
$auditProcWas = Audit-Get $AuditProcess
$password = "Hs" + (-join ((48..57) + (65..90) + (97..122) | Get-Random -Count 10 | ForEach-Object { [char]$_ })) + "!"   # 13 chars: net.exe prompts above 14
try {
    # A cache entry with a long TTL: if --diagnose flushed the cache it would be gone.
    $cached = $null
    foreach ($name in "www.microsoft.com", "example.com", "github.com", "www.bing.com") {
        Resolve-DnsName $name -Type A -ErrorAction SilentlyContinue | Out-Null
        $e = Get-DnsClientCache -Entry $name -ErrorAction SilentlyContinue | Sort-Object TimeToLive -Descending | Select-Object -First 1
        if ($e -and $e.TimeToLive -ge 120) { $cached = $name; break }
    }

    $before = Snapshot
    auditpol /set /subcategory:$AuditWfp /success:enable /failure:enable | Out-Null
    auditpol /set /subcategory:$AuditProcess /success:enable | Out-Null
    Start-Sleep -Seconds 1
    $t0 = Get-Date

    # Positive controls: a connection by the probe and a process started by pwsh.
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0); $listener.Start()
    # Started the same way as --diagnose below (own hidden console), so Windows gives it a
    # console host (conhost.exe) too: the probe itself never starts processes.
    Start-Process $Probe -ArgumentList "tcp", "127.0.0.1", $listener.LocalEndpoint.Port, "2000" -Wait -WindowStyle Hidden
    $listener.Stop()
    cmd.exe /c exit 0

    # Administrator run.
    $adminOut = Join-Path $OutDir "diagnose-admin.json"
    $p = Start-Process $Exe -ArgumentList "--diagnose", "--out", "`"$adminOut`"" -Wait -PassThru -WindowStyle Hidden
    $results.adminExit = $p.ExitCode

    # Standard-user run (fresh local account, no group but Users).
    net user $User /delete 2>$null | Out-Null
    net user $User $password /add | Out-Null
    $shared = Join-Path $env:RUNNER_TEMP "hostsafe-out"
    New-Item -ItemType Directory -Path $shared -Force | Out-Null
    icacls $shared /grant "${User}:(OI)(CI)M" | Out-Null
    $userOut = Join-Path $shared "diagnose-user.json"
    $cred = [pscredential]::new("$env:COMPUTERNAME\$User", (ConvertTo-SecureString $password -AsPlainText -Force))
    $p = Start-Process $Exe -ArgumentList "--diagnose", "--out", "`"$userOut`"" -Credential $cred -LoadUserProfile -Wait -PassThru -WorkingDirectory $shared -WindowStyle Hidden
    $results.userExit = $p.ExitCode
    if (Test-Path $userOut) { Copy-Item $userOut (Join-Path $OutDir "diagnose-user.json") }

    Start-Sleep -Seconds 2
    $after = Snapshot
    $events = Events-Since $t0 @(5156, 5157, 5158, 5159, 4688)
}
finally {
    Audit-Restore $AuditWfp $auditWfpWas
    Audit-Restore $AuditProcess $auditProcWas
    net user $User /delete 2>$null | Out-Null
    Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.LocalPath -like "*\$User*" } | Remove-CimInstance -ErrorAction SilentlyContinue
}

$admin = Get-Content (Join-Path $OutDir "diagnose-admin.json") -Raw | ConvertFrom-Json
$user = if (Test-Path (Join-Path $OutDir "diagnose-user.json")) { Get-Content (Join-Path $OutDir "diagnose-user.json") -Raw | ConvertFrom-Json } else { $null }
$isCg = { param($path) $path -and $path -like "*\claudeguard.exe" }
$conhost = { param($path) $path -like "*\System32\conhost.exe" }
$probeConhost = @($events | Where-Object { $_.Id -eq 4688 -and $_.Parent -like "*\claudeguard.testprobe.exe" -and (& $conhost $_.NewProcess) }).Count
$cgChildren = @($events | Where-Object { $_.Id -eq 4688 -and (& $isCg $_.Parent) })

Check "audit positive control: probe connection recorded" (@($events | Where-Object { $_.Id -in 5156, 5158 -and $_.Application -like "*\claudeguard.testprobe.exe" }).Count -gt 0)
Check "audit positive control: process creation recorded" (@($events | Where-Object { $_.Id -eq 4688 -and $_.NewProcess -like "*\cmd.exe" }).Count -gt 0)
Check "admin run: exit 0" ($results.adminExit -eq 0) $results.adminExit
Check "admin run: reports elevated and queries WFP" ($admin.elevated -eq $true -and $null -ne $admin.claudeGuard)
Check "standard-user run: exit 0" ($results.userExit -eq 0) $results.userExit
Check "standard-user run: not elevated, WFP reported unknown" ($user -and $user.elevated -eq $false -and @($user.unknown | Where-Object { $_ -like "claudeGuard.wfp*Administrator*" }).Count -eq 1)
Check "no network connection or bind by ClaudeGuard.exe" (@($events | Where-Object { $_.Id -ne 4688 -and (& $isCg $_.Application) }).Count -eq 0)
# Windows starts conhost.exe for every console program given its own console; the control
# shows it for the probe, which starts no process. Anything else would be ClaudeGuard's.
Check "control: Windows' console host appears for the test probe too" ($probeConhost -ge 1) $probeConhost
Check "no process started by ClaudeGuard.exe (OS console host excepted)" (@($cgChildren | Where-Object { -not (& $conhost $_.NewProcess) }).Count -eq 0) @($cgChildren | ForEach-Object { $_.NewProcess })
Check "at most one console host per --diagnose run" (@($cgChildren | Where-Object { & $conhost $_.NewProcess }).Count -le 2) @($cgChildren).Count
Check "global network settings unchanged" (Same-Settings $before.settings $after.settings)
Check "ClaudeGuard WFP objects unchanged" (($before.wfpFilterKeys -join ",") -eq ($after.wfpFilterKeys -join ","))
Check "pktmon filters unchanged" ($before.pktmonFilters -eq $after.pktmonFilters)
Check "no log file written, no event source created" ((($before.logFiles -join ",") -eq ($after.logFiles -join ",")) -and $before.eventSource -eq $after.eventSource) @{ before = $before.logFiles; after = $after.logFiles; sourceBefore = $before.eventSource; sourceAfter = $after.eventSource }
if ($cached) {
    Check "DNS cache not flushed ($cached still cached)" ($null -ne (Get-DnsClientCache -Entry $cached -ErrorAction SilentlyContinue))
} else {
    Check "DNS cache check inconclusive (no entry with TTL >= 120 s)" $true
}
$addressSections = ($admin.adapters, $admin.defaultRoute, $admin.claude, $user.adapters | ConvertTo-Json -Depth 8)
Check "reports hold no IP address literals" (-not ($addressSections -match '\b\d{1,3}(\.\d{1,3}){3}\b'))

Write-Results (Join-Path $OutDir "host-safe-results.json")
Throw-IfFailed
