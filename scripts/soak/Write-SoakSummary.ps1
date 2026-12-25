<#
.SYNOPSIS
    Prints the soak result as a Markdown table (and to the GitHub step summary).
#>
param([Parameter(Mandatory)] [string]$InDir)

$md = [System.Collections.Generic.List[string]]::new()
foreach ($f in Get-ChildItem $InDir -Filter "soak-ttl*.json" -ErrorAction SilentlyContinue) {
    $r = Get-Content $f.FullName -Raw | ConvertFrom-Json
    $md.Add("### Soak, EvidenceTtlSeconds = $($r.ttlSeconds) $(@($r.serviceEnvironment) -join ' ') RuleCheck=$(if ($r.ruleCheck) { $r.ruleCheck } else { 'Off' }) (commit $($r.commit), Mihomo $($r.mihomo.tag))")
    $md.Add("")
    $md.Add("| | Idle ($($r.idleMinutes) min) | Churn ($($r.churnMinutes) min, $($r.churn.faults) faults) |")
    $md.Add("|---|---|---|")
    foreach ($k in "cpuPercentWholeMachine", "cpuPercentOfOneCore", "cpuMs", "contextSwitchesPerSecond", "allocatedMBPerMinute") { $md.Add("| $k | $($r.idle.$k) | $($r.churn.$k) |") }
    foreach ($k in "privateWorkingSetMB", "privateBytesMB", "gcHeapMB", "gcCommittedMB", "handles", "threads", "protectedPaths", "logBytes") {
        $i = $r.idle.growth.$k; $c = $r.churn.growth.$k
        $md.Add("| $k (first / max / last; slope per hour) | $($i.first) / $($i.max) / $($i.last); $($i.slopePerHour) | $($c.first) / $($c.max) / $($c.last); $($c.slopePerHour) |")
    }
    $md.Add("")
    if ($r.churn.recovery) {
        $md.Add("| Fault | Count | Not recovered | Ready again p50 / max (ms) |")
        $md.Add("|---|---|---|---|")
        foreach ($p in $r.churn.recovery.PSObject.Properties) { $md.Add("| $($p.Name) | $($p.Value.count) | $($p.Value.notRecovered) | $($p.Value.recoveredMsP50) / $($p.Value.recoveredMsMax) |") }
        $md.Add("")
        $a = $r.churn.audit; $t = $r.churn.appTraffic
        $md.Add("Protected app during churn: $($t.attempts) attempts, $($t.ok) through the TUN, errors $($t.errors | ConvertTo-Json -Compress). Audit: $($a.viaTun) via TUN, $($a.blocked) blocked, **$($a.direct) direct**; core egress while in mode direct: $($a.coreDirect).")
    }
    if ($r.log) { $md.Add("Service log: $($r.log.heartbeats) heartbeat line(s) (expected at least $($r.log.expectedAtLeast), every $($r.log.heartbeatMinutes) min), $($r.log.bytes) bytes, $($r.log.eventLogEntries) Event Log entries.") }
    $md.Add("Start to ready: $($r.startToReadyMs) ms. Service restarts: $($r.serviceRestarts). Failures: $(if ($r.failures.Count) { $r.failures -join '; ' } else { 'none' }).")
    $md.Add("")
}
$text = $md -join "`n"
Write-Host $text
if ($env:GITHUB_STEP_SUMMARY) { $text | Add-Content $env:GITHUB_STEP_SUMMARY }
