# Shared helpers for the CI scripts. Dot-source: . "$PSScriptRoot/common.ps1"

$script:ProviderKey = "5bc8688b-6840-4e71-99a6-8af204c23dcd"
$script:SublayerKey = "15b0bf96-e4fa-43fb-8983-787c4a88bcb0"
$script:results = [ordered]@{}
$script:failures = [System.Collections.Generic.List[string]]::new()

function Check([string]$name, [bool]$ok, $detail = $null) {
    $script:results["check: $name"] = [ordered]@{ ok = $ok; detail = $detail }
    if (-not $ok) { $script:failures.Add("$name $(if ($detail) { ($detail | ConvertTo-Json -Compress -Depth 6) })") }
    Write-Host ("[{0}] {1}" -f ($(if ($ok) { "PASS" } else { "FAIL" }), $name))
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

# Machine-wide settings ClaudeGuard must never change.
function Global-Settings {
    $dns = Get-DnsClientServerAddress -ErrorAction SilentlyContinue |
        Sort-Object InterfaceAlias, AddressFamily |
        ForEach-Object { "$($_.InterfaceAlias)|$($_.AddressFamily)|$($_.ServerAddresses -join ',')" }
    $v6 = Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue |
        Sort-Object Name | ForEach-Object { "$($_.Name)|$($_.Enabled)" }
    $fw = Get-NetFirewallProfile | Sort-Object Name | ForEach-Object { "$($_.Name)|$($_.DefaultOutboundAction)|$($_.DefaultInboundAction)|$($_.Enabled)" }
    $rules = (Get-NetFirewallRule -ErrorAction SilentlyContinue | Measure-Object).Count
    $nrpt = (Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Measure-Object).Count
    return [ordered]@{ dns = $dns; ipv6 = $v6; firewallProfiles = $fw; firewallRuleCount = $rules; nrptRuleCount = $nrpt }
}

function Same-Settings($a, $b) { ($a | ConvertTo-Json -Depth 5) -eq ($b | ConvertTo-Json -Depth 5) }

# Every node in a netsh WFP dump whose text mentions $guid, with the enclosing object.
function Find-GuidInWfpXml([string]$xmlPath, [string]$guid) {
    # netsh dumps may hold several top-level elements and characters that are invalid in
    # XML (in other products' display names): drop declarations and invalid characters,
    # and wrap everything in one root.
    $text = [System.IO.File]::ReadAllText($xmlPath)
    $text = [regex]::Replace($text, '<\?xml[^>]*\?>', '')
    $text = [regex]::Replace($text, '[^\x09\x0A\x0D\x20-\uD7FF\uE000-\uFFFD]', '')
    $x = [System.Xml.XmlDocument]::new()
    $x.LoadXml("<netshdump>$text</netshdump>")
    $hits = @()
    foreach ($leaf in $x.SelectNodes("//*[not(*)]")) {
        if ($leaf.InnerText -notmatch [regex]::Escape($guid)) { continue }
        # Walk up to the nearest <item> (one filter / provider / sublayer entry).
        $item = $leaf
        while ($item -and $item.LocalName -ne "item") { $item = $item.ParentNode }
        $path = @(); $n = $leaf
        while ($n -and $n.NodeType -eq "Element") { $path = ,$n.LocalName + $path; $n = $n.ParentNode }
        $hits += [ordered]@{
            path = ($path -join "/")
            name = if ($item) { $item.displayData.name } else { $null }
            filterKey = if ($item) { $item.filterKey } else { $null }
            layerKey = if ($item) { $item.layerKey } else { $null }
            action = if ($item -and $item.action) { $item.action.type } else { $null }
            flags = if ($item -and $item.flags) { ($item.flags.item -join ",") } else { $null }
        }
    }
    return ,$hits
}

# ClaudeGuard's objects in WFP, from netsh dumps (independent of our own code).
function ClaudeGuard-WfpObjects([string]$workDir) {
    $filtersXml = Join-Path $workDir "wfp-filters.xml"
    $stateXml = Join-Path $workDir "wfp-state.xml"
    Remove-Item $filtersXml, $stateXml -ErrorAction SilentlyContinue
    netsh wfp show filters file="$filtersXml" | Out-Null
    netsh wfp show state file="$stateXml" | Out-Null
    $filterHits = Find-GuidInWfpXml $filtersXml $script:ProviderKey
    $stateProvider = Find-GuidInWfpXml $stateXml $script:ProviderKey
    $stateSublayer = Find-GuidInWfpXml $stateXml $script:SublayerKey
    return [ordered]@{
        filterKeys = @($filterHits | Where-Object { $_.filterKey } | ForEach-Object { $_.filterKey } | Sort-Object -Unique)
        filterXmlHits = $filterHits
        stateProviderHits = $stateProvider.Count
        stateSublayerHits = $stateSublayer.Count
        stateHits = @($stateProvider + $stateSublayer | ForEach-Object { $_.path } | Sort-Object -Unique)
    }
}

function Write-Results([string]$outFile) {
    $script:results.failures = $script:failures
    New-Item -ItemType Directory -Path (Split-Path $outFile) -Force | Out-Null
    $script:results | ConvertTo-Json -Depth 10 | Set-Content $outFile -Encoding utf8
}

function Throw-IfFailed {
    if ($script:failures.Count -gt 0) {
        $script:failures | ForEach-Object { Write-Host "FAILED: $_" }
        throw "$($script:failures.Count) check(s) failed"
    }
}
