using System.Text.RegularExpressions;
using ClaudeGuard.Protection;

namespace ClaudeGuard.Adapters;

/// <summary>A validated <see cref="CustomCoreOptions"/>: exactly one controller endpoint, never a LAN address.</summary>
public sealed partial record CustomCoreSpec(
    string Name,
    string Executable,
    string ProcessName,
    string? PipeName,
    ushort? ControllerPort,
    string? TunAdapter,
    IReadOnlyList<ushort> ProxyPorts)
{
    /// <summary>Not configured: (null, null). Invalid: (null, problem), and the custom core gives no permit.</summary>
    public static (CustomCoreSpec? Spec, string? Problem) From(CustomCoreOptions? o)
    {
        if (o is null || string.IsNullOrWhiteSpace(o.Executable))
        {
            return (null, null);
        }

        var name = string.IsNullOrWhiteSpace(o.Name) || o.Name.Length > 40 || o.Name.Any(char.IsControl) ? "Custom" : o.Name.Trim();
        var exe = o.Executable.Trim();
        // A fully qualified Windows path to an .exe, no relative segments or wildcards.
        if (!WindowsExePath().IsMatch(exe) || exe.Contains(@"\..\", StringComparison.Ordinal) || exe.Contains(@"\.\", StringComparison.Ordinal))
        {
            return (null, $"Protection:Path:CustomCore: Executable must be a full path to an .exe (got '{exe}'): custom core not used");
        }

        var file = exe[(exe.LastIndexOf('\\') + 1)..];
        var processName = file[..^4];

        string? pipe = null;
        ushort? port = null;
        var controller = o.Controller?.Trim() ?? "";
        if (controller.StartsWith("pipe:", StringComparison.OrdinalIgnoreCase) && PipeNamePattern().IsMatch(controller[5..]))
        {
            pipe = controller[5..];
        }
        else if (LoopbackEndpoint().Match(controller) is { Success: true } m && ushort.TryParse(m.Groups["port"].Value, out var p) && p > 0)
        {
            port = p;
        }
        else
        {
            return (null, $"Protection:Path:CustomCore: Controller must be \"pipe:NAME\" or \"127.0.0.1:PORT\" (got '{controller}'): custom core not used");
        }

        var tun = string.IsNullOrWhiteSpace(o.TunAdapter) ? null : o.TunAdapter.Trim();
        if (tun is { Length: > 128 })
        {
            return (null, "Protection:Path:CustomCore: TunAdapter is too long: custom core not used");
        }

        var ports = (o.ProxyPorts ?? []).Where(x => x > 0).Distinct().ToList();
        return (new CustomCoreSpec(name, exe, processName, pipe, port, tun, ports), null);
    }

    public string Label => $"Custom core '{Name}'";

    [GeneratedRegex(@"^[A-Za-z]:\\[^*?""<>|:]+\.exe$", RegexOptions.IgnoreCase)]
    private static partial Regex WindowsExePath();

    [GeneratedRegex(@"^[A-Za-z0-9._-]{1,80}$")]
    private static partial Regex PipeNamePattern();

    [GeneratedRegex(@"^(127\.0\.0\.1|localhost):(?<port>\d{1,5})$", RegexOptions.IgnoreCase)]
    private static partial Regex LoopbackEndpoint();
}

/// <summary>
/// Classifies the user-specified core from processes, adapters and its controller. Only
/// processes running from exactly the configured path count; a controller answer counts
/// only if it came from one of them. Without an answering controller nothing is permitted.
/// </summary>
public static class CustomCoreClassifier
{
    public static IReadOnlyList<CoreProcess> Cores(SystemSnapshot snapshot, CustomCoreSpec spec) =>
        snapshot.Processes.Where(p => p.Path is not null && p.Path.Equals(spec.Executable, StringComparison.OrdinalIgnoreCase)).ToList();

    public static ProxyObservation? Classify(SystemSnapshot snapshot, CustomCoreSpec spec, ControllerFact? controller, string? controllerProblem)
    {
        var cores = Cores(snapshot, spec);
        if (cores.Count == 0)
        {
            return null;
        }

        if (controller is not null && cores.All(c => c.Pid != controller.ServerPid))
        {
            controllerProblem = "controller answered from a process that is not the configured core";
            controller = null;
        }

        var facts = new List<string>
        {
            $"core: {spec.Executable} (pid {string.Join(", ", cores.Select(c => c.Pid))}{(cores[0].FileVersion is { } v ? ", " + v : "")})",
        };
        var unknowns = new List<string>();
        var check = EvidenceCheck.Processes;
        if (cores.Count > 1)
        {
            unknowns.Add("more than one process runs from the core path: only the one serving the controller counts");
        }

        if (controller is null)
        {
            unknowns.Add($"controller not available ({controllerProblem ?? "not queried"}): mode and DIRECT unknown, nothing permitted");
        }
        else
        {
            check |= EvidenceCheck.Controller | (controller.Mode is null ? 0 : EvidenceCheck.Mode)
                | (controller.GlobalSelection is SelectionOutcome.Proxied or SelectionOutcome.Direct ? EvidenceCheck.GlobalSelection : 0);
            facts.Add(ClashVergeRevClassifier.Describe(controller));
        }

        // The TUN adapter: as the controller reports it; the configured alias must not contradict it.
        var alias = controller?.TunDevice ?? spec.TunAdapter;
        NetworkAdapterFact? tun = null;
        var tunUp = false;
        if (controller?.TunDevice is { } reported && spec.TunAdapter is { } configured && !reported.Equals(configured, StringComparison.OrdinalIgnoreCase))
        {
            unknowns.Add($"the controller reports TUN device '{reported}', not the configured '{configured}': TUN not used");
            alias = null;
        }

        if (alias is not null && controller?.TunEnabled != false)
        {
            check |= EvidenceCheck.TunAdapter;
            var matches = snapshot.Adapters.Where(a => a.Alias.Equals(alias, StringComparison.OrdinalIgnoreCase)).ToList();
            tun = matches.Count == 1 ? matches[0] : null;
            tunUp = tun is { Up: true };
            facts.Add(matches.Count == 0 ? $"adapter '{alias}' not present" : matches.Count > 1 ? $"adapter alias '{alias}' is ambiguous" : $"adapter '{alias}' {(tun!.Up ? "up" : "down")} (index {tun.IfIndex})");
            if (controller is not null && controller.TunEnabled is null)
            {
                unknowns.Add($"the controller does not report TUN: adapter '{alias}' is the configured one, not confirmed by the core");
            }
        }

        var verdict = controller?.RoutesThroughProxy == false ? PathVerdict.CoreDirect
            : tunUp ? PathVerdict.TunUp
            : alias is not null && controller?.TunEnabled == true ? PathVerdict.TunExpectedButDown
            : controller is null ? PathVerdict.Unknown
            : PathVerdict.SystemProxyOnly;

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

        return new ProxyObservation(ProxyClient.Custom, cores[0].FileVersion, tunUp ? TunCombination.Custom : TunCombination.None, verdict, cores,
            tunUp ? tun : null, facts, unknowns, controller is null ? "processes + adapters" : $"processes + adapters + controller ({controller.Kind})", snapshot.TakenUtc)
        {
            Controller = controller,
            Checked = check,
            ProxyPorts = [.. (controller?.ProxyPorts ?? []).Concat(spec.ProxyPorts).Distinct()],
            Label = spec.Label,
        };
    }
}
