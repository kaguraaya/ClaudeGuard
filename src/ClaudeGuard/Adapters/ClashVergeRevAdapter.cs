namespace ClaudeGuard.Adapters;

/// <summary>
/// Classifies Clash Verge Rev / Mihomo from processes and adapters only. Mihomo names its
/// Windows TUN adapter "Meta" unless the profile sets tun.device (Clash Verge Rev's
/// template leaves it unset). Mode, rules and DIRECT need the controller (named pipe,
/// next step) and are reported as unknown.
/// </summary>
public static class ClashVergeRevClassifier
{
    public const string DefaultTunAlias = "Meta";

    public static ProxyObservation? Classify(SystemSnapshot snapshot, string? tunAliasOverride = null)
    {
        var gui = snapshot.Processes.FirstOrDefault(p => p.Name.Equals("clash-verge", StringComparison.OrdinalIgnoreCase));
        var service = snapshot.Processes.FirstOrDefault(p => p.Name.Equals("clash-verge-service", StringComparison.OrdinalIgnoreCase));
        var cores = snapshot.Processes.Where(p => p.Name.StartsWith("verge-mihomo", StringComparison.OrdinalIgnoreCase)).ToList();
        if (gui is null && cores.Count == 0)
        {
            return null;
        }

        var alias = string.IsNullOrWhiteSpace(tunAliasOverride) ? DefaultTunAlias : tunAliasOverride;
        var facts = new List<string>
        {
            $"cores: {(cores.Count == 0 ? "none" : string.Join(", ", cores.Select(c => c.Name + (c.FileVersion is null ? "" : " " + c.FileVersion))))}",
            service is null ? "Clash Verge Rev service not running (TUN needs it; the client turns TUN off without it)" : "Clash Verge Rev service running",
        };
        var unknowns = new List<string> { "controller not queried yet: mode, rules and DIRECT unknown" };
        if (tunAliasOverride is null)
        {
            unknowns.Add($"TUN adapter assumed to be '{DefaultTunAlias}' (tun.device not read)");
        }

        if (cores.Count == 0)
        {
            return new ProxyObservation(ProxyClient.ClashVergeRev, gui?.FileVersion, TunCombination.Unknown, PathVerdict.NotRunning, cores, null,
                [.. facts, "Clash Verge Rev runs but its core does not"], unknowns, "processes + adapters", snapshot.TakenUtc);
        }

        if (cores.Count > 1)
        {
            unknowns.Add("more than one Mihomo core running");
        }

        var matches = snapshot.Adapters.Where(a => a.Alias.Equals(alias, StringComparison.OrdinalIgnoreCase)).ToList();
        var tun = matches.Count == 1 ? matches[0] : null;
        PathVerdict verdict;
        TunCombination combination;
        if (tun is { Up: true })
        {
            combination = TunCombination.Mihomo;
            verdict = PathVerdict.TunUp;
            facts.Add($"adapter '{alias}' up (index {tun.IfIndex})");
            unknowns.Add("routing rules / DIRECT not checked (TUN up does not prove Claude's traffic is proxied)");
        }
        else
        {
            // TUN off by choice and TUN auto-disabled look the same without the controller.
            combination = TunCombination.Unknown;
            verdict = PathVerdict.Unknown;
            facts.Add(matches.Count == 0 ? $"adapter '{alias}' not present" : matches.Count > 1 ? $"adapter alias '{alias}' is ambiguous" : $"adapter '{alias}' down");
            unknowns.Add("TUN disabled by the user or turned off by the client: cannot tell without the controller");
        }

        return new ProxyObservation(ProxyClient.ClashVergeRev, gui?.FileVersion, combination, verdict, cores, tun, facts, unknowns,
            "processes + adapters", snapshot.TakenUtc);
    }
}

public static class ProxyObserver
{
    public static IReadOnlyList<ProxyObservation> ObserveAll(SystemSnapshot snapshot, string? clashTunAlias = null) =>
        new[]
        {
            ClashVergeRevClassifier.Classify(snapshot, clashTunAlias),
            V2rayNClassifier.Classify(snapshot, V2rayNClassifier.ReadSettingsFor),
        }.Where(o => o is not null).Select(o => o!).ToList();
}
