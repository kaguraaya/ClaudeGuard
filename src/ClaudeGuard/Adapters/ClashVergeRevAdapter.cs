namespace ClaudeGuard.Adapters;

/// <summary>
/// Classifies Clash Verge Rev / Mihomo from processes, adapters and, when it answers,
/// Mihomo's controller over its named pipe (mode, TUN switch and device, proxy ports,
/// global selection). Without the controller, mode and DIRECT are reported as unknown and
/// the TUN adapter is assumed to be "Meta" (Mihomo's Windows default).
/// </summary>
public static class ClashVergeRevClassifier
{
    public const string DefaultTunAlias = "Meta";

    public static bool IsCore(CoreProcess p) => p.Name.StartsWith("verge-mihomo", StringComparison.OrdinalIgnoreCase);

    public static ProxyObservation? Classify(SystemSnapshot snapshot, string? tunAliasOverride = null, ControllerFact? controller = null, string? controllerProblem = null)
    {
        var gui = snapshot.Processes.FirstOrDefault(p => p.Name.Equals("clash-verge", StringComparison.OrdinalIgnoreCase));
        var service = snapshot.Processes.FirstOrDefault(p => p.Name.Equals("clash-verge-service", StringComparison.OrdinalIgnoreCase));
        var cores = snapshot.Processes.Where(IsCore).ToList();
        if (gui is null && cores.Count == 0)
        {
            return null;
        }

        // A controller answer only counts if it came from one of the cores seen here.
        if (controller is not null && cores.All(c => c.Pid != controller.ServerPid))
        {
            controllerProblem = "controller answered from a process that is not a listed core";
            controller = null;
        }

        var alias = !string.IsNullOrWhiteSpace(tunAliasOverride) ? tunAliasOverride : controller?.TunDevice ?? DefaultTunAlias;
        var facts = new List<string>
        {
            $"cores: {(cores.Count == 0 ? "none" : string.Join(", ", cores.Select(c => c.Name + (c.FileVersion is null ? "" : " " + c.FileVersion))))}",
            service is null ? "Clash Verge Rev service not running (TUN needs it; the client turns TUN off without it)" : "Clash Verge Rev service running",
        };
        var unknowns = new List<string>();
        var check = EvidenceCheck.Processes | EvidenceCheck.TunAdapter;
        if (controller is null)
        {
            unknowns.Add($"controller not available ({controllerProblem ?? "not queried"}): mode and DIRECT unknown");
        }
        else
        {
            check |= EvidenceCheck.Controller | (controller.Mode is null ? 0 : EvidenceCheck.Mode)
                | (controller.GlobalSelection is SelectionOutcome.Proxied or SelectionOutcome.Direct ? EvidenceCheck.GlobalSelection : 0);
            facts.Add(Describe(controller));
        }

        if (tunAliasOverride is null && controller?.TunDevice is null && controller?.TunEnabled != false)
        {
            unknowns.Add($"TUN adapter assumed to be '{DefaultTunAlias}' (tun.device not reported)");
        }

        (TunCombination Combination, PathVerdict Verdict, NetworkAdapterFact? Tun) result;
        if (cores.Count == 0)
        {
            facts.Add("Clash Verge Rev runs but its core does not");
            result = (TunCombination.Unknown, PathVerdict.NotRunning, null);
        }
        else
        {
            if (cores.Count > 1)
            {
                unknowns.Add("more than one Mihomo core running");
            }

            var matches = snapshot.Adapters.Where(a => a.Alias.Equals(alias, StringComparison.OrdinalIgnoreCase)).ToList();
            var tun = matches.Count == 1 ? matches[0] : null;
            facts.Add(matches.Count == 0 ? $"adapter '{alias}' not present" : matches.Count > 1 ? $"adapter alias '{alias}' is ambiguous" : $"adapter '{alias}' {(tun!.Up ? "up" : "down")} (index {tun.IfIndex})");
            var tunUp = tun is { Up: true };

            if (controller?.RoutesThroughProxy == false)
            {
                result = (controller.TunEnabled == true ? TunCombination.Mihomo : TunCombination.None, PathVerdict.CoreDirect, tun);
            }
            else if (controller?.TunEnabled == false)
            {
                result = (TunCombination.None, PathVerdict.SystemProxyOnly, null);
            }
            else if (tunUp)
            {
                result = (TunCombination.Mihomo, PathVerdict.TunUp, tun);
            }
            else if (controller?.TunEnabled == true)
            {
                result = (TunCombination.Mihomo, PathVerdict.TunExpectedButDown, tun);
            }
            else
            {
                // TUN off by choice and TUN auto-disabled look the same without the controller.
                unknowns.Add("TUN disabled by the user or turned off by the client: cannot tell without the controller");
                result = (TunCombination.Unknown, PathVerdict.Unknown, null);
            }

            if (controller is not null && controller.RoutesThroughProxy is null)
            {
                unknowns.Add(controller.Mode is null ? "mode not reported" : $"mode '{controller.Mode}': where the global selection ends could not be followed");
            }
            else if (controller?.RoutesThroughProxy == true && controller.Rules is { } rules)
            {
                facts.Add(rules.Describe());
            }
            else if (controller?.RoutesThroughProxy == true && controller.GlobalSelection == SelectionOutcome.NotApplicable)
            {
                unknowns.Add("rule mode: whether a rule sends Claude's connections DIRECT is not checked (Protection:Path:RuleCheck is Off)");
            }
        }

        return new ProxyObservation(ProxyClient.ClashVergeRev, gui?.FileVersion, result.Combination, result.Verdict, cores, result.Tun, facts, unknowns,
            controller is null ? "processes + adapters" : "processes + adapters + controller (named pipe)", snapshot.TakenUtc)
        {
            Controller = controller,
            Checked = check,
            ProxyPorts = controller?.ProxyPorts ?? [],
        };
    }

    internal static string Describe(ControllerFact c) =>
        $"controller ({c.Kind}, pid {c.ServerPid}): {c.Version}; mode {c.Mode ?? "?"}"
        + (c.GlobalSelection == SelectionOutcome.NotApplicable ? "" : $" (global selection ends: {c.GlobalSelection})")
        + (c.TunEnabled is null ? "" : $"; TUN {(c.TunEnabled.Value ? "on" : "off")}{(c.TunDevice is null ? "" : $" (device '{c.TunDevice}')")}")
        + (c.ProxyPorts.Count == 0 ? "" : $"; proxy ports {string.Join(", ", c.ProxyPorts)}");
}

public static class ProxyObserver
{
    /// <summary>Processes, adapters and settings only (no controller).</summary>
    public static IReadOnlyList<ProxyObservation> ObserveAll(SystemSnapshot snapshot, string? clashTunAlias = null) =>
        new[]
        {
            ClashVergeRevClassifier.Classify(snapshot, clashTunAlias),
            V2rayNClassifier.Classify(snapshot, V2rayNClassifier.ReadSettingsFor),
        }.Where(o => o is not null).Select(o => o!).ToList();

    /// <summary>Also asks the cores' controllers. Only the endpoints the clients themselves use are contacted.</summary>
    public static async Task<IReadOnlyList<ProxyObservation>> ObserveAsync(
        SystemSnapshot snapshot,
        IControllerProbe probe,
        Func<string, (V2rayNSettings? Settings, string? Problem)> readV2rayNSettings,
        CancellationToken ct,
        RuleCheckRequest? rules = null,
        CustomCoreSpec? custom = null)
    {
        var result = new List<ProxyObservation>();

        var mihomo = snapshot.Processes.Where(ClashVergeRevClassifier.IsCore).Select(p => p.Pid).ToHashSet();
        ControllerFact? clash = null;
        string? clashProblem = null;
        if (mihomo.Count > 0)
        {
            (clash, clashProblem) = await probe.QueryMihomoPipeAsync(mihomo, ct, rules).ConfigureAwait(false);
        }

        if (ClashVergeRevClassifier.Classify(snapshot, null, clash, clashProblem) is { } c)
        {
            result.Add(c);
        }

        // Read v2rayN's settings once; the classifier and the controller port both need them.
        var cache = new Dictionary<string, (V2rayNSettings?, string?)>(StringComparer.OrdinalIgnoreCase);
        (V2rayNSettings?, string?) Read(string dir) => cache.TryGetValue(dir, out var v) ? v : cache[dir] = readV2rayNSettings(dir);

        ControllerFact? singBox = null;
        string? singBoxProblem = null;
        var (singBoxCore, settings) = V2rayNClassifier.SingBoxCoreAndSettings(snapshot, Read);
        if (singBoxCore is not null)
        {
            if (settings is null)
            {
                singBoxProblem = "v2rayN settings unknown, so the controller port is unknown";
            }
            else
            {
                (singBox, singBoxProblem) = await probe.QueryLoopbackApiAsync(singBoxCore.Pid, V2rayNClassifier.ControllerPort(settings), ct, rules).ConfigureAwait(false);
            }
        }

        if (V2rayNClassifier.Classify(snapshot, Read, singBox, singBoxProblem) is { } v)
        {
            result.Add(v);
        }

        // The user-specified core: only its configured endpoint, only if served by a process
        // running from its configured path.
        if (custom is not null)
        {
            var cores = CustomCoreClassifier.Cores(snapshot, custom);
            ControllerFact? fact = null;
            string? problem = null;
            if (cores.Count > 0)
            {
                if (custom.PipeName is { } pipe)
                {
                    (fact, problem) = await probe.QueryPipeAsync(pipe, cores.Select(p => p.Pid).ToHashSet(), ct, rules).ConfigureAwait(false);
                }
                else
                {
                    // Several processes from the same path (e.g. a client core and a chained one):
                    // only the one that owns the controller port can answer (checked before connecting).
                    var problems = new List<string>();
                    foreach (var core in cores.Take(4))
                    {
                        (fact, problem) = await probe.QueryLoopbackApiAsync(core.Pid, custom.ControllerPort!.Value, ct, rules).ConfigureAwait(false);
                        if (fact is not null)
                        {
                            break;
                        }

                        problems.Add(problem ?? "no answer");
                    }

                    problem = fact is null ? string.Join("; ", problems.Distinct()) : null;
                }
            }

            if (CustomCoreClassifier.Classify(snapshot, custom, fact, problem) is { } x)
            {
                result.Add(x);
            }
        }

        return result;
    }
}
