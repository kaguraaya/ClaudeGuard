using ClaudeGuard.Wfp;

namespace ClaudeGuard.Protection;

/// <summary>Which kind of verified path the user approves (Protection:Path:Require).</summary>
public enum PathRequirement
{
    /// <summary>Default: any verified path (TUN or local proxy port) of an approved client.</summary>
    Any,

    /// <summary>TUN only: a verified local proxy port never gives a permit; TUN off = no network.</summary>
    Tun,

    /// <summary>Local proxy port only: a verified TUN gives no permit.</summary>
    LocalProxy,

    /// <summary>The configured value is not understood: nothing is permitted (fail closed).</summary>
    Invalid,
}

/// <summary>
/// The user's approved network conditions (v4 §3.1), kept apart from what was observed.
/// The verifier observes paths; this policy decides which of them may become permits. It
/// only removes permits, never adds one: an unmet requirement means "blocked, and why",
/// never a fall-back to another path or client.
/// </summary>
public sealed record PathPolicy(PathRequirement Require, IReadOnlySet<string>? Clients, IReadOnlyList<string> Problems)
{
    public static readonly string[] KnownClients = ["ClashVergeRev", "V2rayN", "Custom"];

    public static PathPolicy From(PathVerificationOptions options)
    {
        var problems = new List<string>();
        var require = (options.Require ?? "Any").Trim() switch
        {
            var r when r.Equals("Any", StringComparison.OrdinalIgnoreCase) || r.Length == 0 => PathRequirement.Any,
            var r when r.Equals("Tun", StringComparison.OrdinalIgnoreCase) => PathRequirement.Tun,
            var r when r.Equals("LocalProxy", StringComparison.OrdinalIgnoreCase) => PathRequirement.LocalProxy,
            _ => PathRequirement.Invalid,
        };
        if (require == PathRequirement.Invalid)
        {
            problems.Add($"Protection:Path:Require = '{options.Require}' is not one of Any, Tun, LocalProxy: nothing is permitted until it is fixed");
        }

        HashSet<string>? clients = null;
        if (options.Clients is { Count: > 0 })
        {
            clients = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var c in options.Clients)
            {
                var known = KnownClients.FirstOrDefault(k => k.Equals(c?.Trim(), StringComparison.OrdinalIgnoreCase));
                if (known is null)
                {
                    problems.Add($"Protection:Path:Clients: '{c}' is not a supported client ({string.Join(", ", KnownClients)}); ignored");
                }
                else
                {
                    clients.Add(known);
                }
            }
        }

        return new PathPolicy(require, clients, problems);
    }

    public bool IsDefault => Require == PathRequirement.Any && Clients is null && Problems.Count == 0;

    public bool AllowsClient(string client) => Clients is null || Clients.Contains(client);

    public string Describe() =>
        $"approved: {Require switch { PathRequirement.Tun => "TUN only", PathRequirement.LocalProxy => "local proxy port only", PathRequirement.Invalid => "nothing (invalid setting)", _ => "TUN or local proxy port" }}"
        + (Clients is null ? "" : $", clients {(Clients.Count == 0 ? "none" : string.Join(", ", Clients.Order()))}");

    /// <summary>Removes the paths the policy does not approve. Never adds a path.</summary>
    public PathEvidence Apply(PathEvidence evidence)
    {
        if (IsDefault)
        {
            return evidence;
        }

        var kept = Require switch
        {
            PathRequirement.Any => evidence.Paths,
            PathRequirement.Tun => evidence.Paths.Where(p => p is VerifiedPath.Interface).ToList(),
            PathRequirement.LocalProxy => evidence.Paths.Where(p => p is VerifiedPath.LoopbackProxy).ToList(),
            _ => [],
        };
        var notes = new List<string>(evidence.Notes) { $"Network policy: {Describe()}" };
        notes.AddRange(Problems);
        var dropped = evidence.Paths.Count - kept.Count;
        if (dropped > 0)
        {
            notes.Add($"Network policy: {dropped} verified path(s) not approved ({Describe()}): no permit for them");
        }

        IReadOnlyList<string> withheld = dropped > 0 || Require == PathRequirement.Invalid ? [.. evidence.Withheld, WithheldReason.Policy] : evidence.Withheld;
        if (kept.Count == 0)
        {
            return new PathEvidence([], string.Empty, evidence.Source, notes) { ExpiresUtc = evidence.ExpiresUtc, Withheld = withheld, Dns = evidence.Dns };
        }

        return evidence with { Paths = kept, Fingerprint = evidence.Fingerprint + $"|policy:{Require}", Notes = notes, Withheld = withheld };
    }
}
