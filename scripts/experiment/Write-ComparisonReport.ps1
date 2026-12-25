<#
.SYNOPSIS
    Builds the comparison table from every group's summary.json (found recursively).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$InDir,
    [Parameter(Mandatory)] [string]$OutFile
)

$ErrorActionPreference = "Stop"
$groups = [ordered]@{}
foreach ($f in Get-ChildItem $InDir -Recurse -Filter summary.json) {
    $j = Get-Content $f.FullName -Raw | ConvertFrom-Json
    $groups[$j.environment.group] = $j
}
$order = @("A", "B", "C", "D1", "D2", "D3") | Where-Object { $groups.Contains($_) }
$scenarios = [System.Collections.Generic.List[string]]::new()
$titles = @{}
foreach ($g in $order) {
    foreach ($p in $groups[$g].scenarios.PSObject.Properties) {
        if (-not $scenarios.Contains($p.Name)) { $scenarios.Add($p.Name); $titles[$p.Name] = $p.Value.title }
    }
}

$lines = [System.Collections.Generic.List[string]]::new()
$lines.Add("# Comparison experiment")
$lines.Add("")
$lines.Add("Cell: failed rounds / rounds (Wilson 95 % upper bound); unauthorized connections in total; p95 of the last unauthorized connection after the event.")
$lines.Add("")
$lines.Add("| Scenario | " + ($order -join " | ") + " |")
$lines.Add("|---|" + (($order | ForEach-Object { "---" }) -join "|") + "|")
foreach ($id in $scenarios) {
    $cells = foreach ($g in $order) {
        $s = $groups[$g].scenarios.$id
        if (-not $s) { "-" }
        elseif (-not $s.applicable) { "n/a" }
        else {
            $ub = if ($s.wilson95) { [Math]::Round(100 * $s.wilson95[1]) } else { "?" }
            $tail = if ($s.unauthorizedTotal -gt 0) { "; last +$($s.lastLeakAfterEventMs.p95) ms" } else { "" }
            "$($s.failedRounds)/$($s.rounds) (≤$ub %); $($s.unauthorizedTotal)$tail"
        }
    }
    $lines.Add("| $id $($titles[$id]) | " + ($cells -join " | ") + " |")
}

$lines.Add("")
$lines.Add("| Availability and side effects | " + ($order -join " | ") + " |")
$lines.Add("|---|" + (($order | ForEach-Object { "---" }) -join "|") + "|")
$lines.Add("| S0 rounds where the protected app was proxied and never blocked | " + (($order | ForEach-Object { $s = $groups[$_].scenarios.S0; if ($s) { "$($s.availableRounds)/$($s.rounds)" } else { "-" } }) -join " | ") + " |")
$lines.Add("| Other programs' DNS (system resolver) with the core running | " + (($order | ForEach-Object { $e = $groups[$_].environment; "$(if ($e.controlDnsWithCore) { 'works' } else { 'fails' }) (before: $(if ($e.controlDnsBeforeCore) { 'works' } else { 'fails' }))" }) -join " | ") + " |")
$lines.Add("| Control app connections blocked (all scenarios) | " + (($order | ForEach-Object { ($groups[$_].scenarios.PSObject.Properties.Value | Where-Object { $_.applicable } | Measure-Object controlBlockedTotal -Sum).Sum }) -join " | ") + " |")
$lines.Add("| Ready again after a round, p95 ms (worst scenario) | " + (($order | ForEach-Object { ($groups[$_].scenarios.PSObject.Properties.Value | Where-Object { $_.applicable } | ForEach-Object { $_.readyMs.p95 } | Measure-Object -Maximum).Maximum }) -join " | ") + " |")
$lines.Add("| pktmon SYNs vs audited connections from the NIC (all scenarios) | " + (($order | ForEach-Object { $v = $groups[$_].scenarios.PSObject.Properties.Value | Where-Object { $_.applicable }; "$(($v | ForEach-Object { $_.crossCheck.pktmonSyn443FromNic } | Measure-Object -Sum).Sum) / $(($v | Measure-Object -Property { $_.crossCheck.audited443FromNic } -Sum).Sum)" }) -join " | ") + " |")
$lines.Add("")
foreach ($g in $order) {
    $e = $groups[$g].environment
    $lines.Add("- $g`: mihomo $($e.mihomo.tag)$(if ($e.singbox) { ", sing-box $($e.singbox.tag)" }); $($e.windows); pktmon $($e.pktmon)$(if ($e.guard) { "; ClaudeGuard $($e.guard.commit) source=$($e.guard.source) discovery=$($e.guard.discovery) ttl=$($e.guard.evidenceTtlSeconds)s" })")
}

$text = $lines -join "`n"
New-Item -ItemType Directory -Force -Path (Split-Path $OutFile) | Out-Null
Set-Content $OutFile $text -Encoding utf8
if ($env:GITHUB_STEP_SUMMARY) { Add-Content $env:GITHUB_STEP_SUMMARY $text }
Write-Host $text
