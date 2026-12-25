using System.Net;
using ClaudeGuard.Wfp;
using ClaudeGuard.Wfp.Loopback;

namespace ClaudeGuard.Protection;

/// <summary>
/// Approved networks, step 1 (v4 §4.2; local facts only, no external request): the user's
/// CIDR lists remove paths, never add one. LocalNetworks: no path unless an active non-tunnel
/// adapter with a gateway has an address in a listed network. TunNetworks: a TUN path counts
/// only if that adapter's address or gateway is listed. An invalid entry, or adapter facts
/// that cannot be read, permit nothing (fail closed). Addresses are compared in memory and
/// never written to notes or logs: notes name the configured networks and the verdict only.
/// </summary>
public sealed record NetworkScope(IReadOnlyList<IPNetwork> Local, IReadOnlyList<IPNetwork> Tun, IReadOnlyList<string> Problems)
{
    public const string ExitNote = "this checks addresses on this computer only; it cannot prove the public exit";

    public bool IsEmpty => Local.Count == 0 && Tun.Count == 0 && Problems.Count == 0;

    public static NetworkScope From(PathVerificationOptions o)
    {
        var problems = new List<string>();
        return new NetworkScope(Parse(o.LocalNetworks, "LocalNetworks", problems), Parse(o.TunNetworks, "TunNetworks", problems), problems);
    }

    /// <summary>Parses CIDR entries ("192.168.1.0/24", "fd00::/8"; a bare address is a single host).</summary>
    public static IReadOnlyList<IPNetwork> Parse(IEnumerable<string>? entries, string name, List<string> problems)
    {
        var result = new List<IPNetwork>();
        foreach (var raw in entries ?? [])
        {
            var text = raw.Trim();
            if (text.Length == 0)
            {
                continue;
            }

            if (TryParseNetwork(text, out var network))
            {
                result.Add(network);
            }
            else
            {
                problems.Add($"Protection:Path:{name}: '{text}' is not a network (CIDR such as 192.168.1.0/24): no permit until it is fixed");
            }
        }

        return result;
    }

    /// <summary>"a.b.c.d/n" or "x::/n" (host bits cleared: 192.168.1.23/24 is 192.168.1.0/24), or a bare address (one host).</summary>
    public static bool TryParseNetwork(string text, out IPNetwork network)
    {
        network = default;
        var slash = text.IndexOf('/');
        if (!IPAddress.TryParse(slash < 0 ? text : text[..slash], out var address) || (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && address.ScopeId != 0))
        {
            return false;
        }

        var bits = address.GetAddressBytes();
        var max = bits.Length * 8;
        var prefix = max;
        if (slash >= 0 && (!int.TryParse(text[(slash + 1)..], System.Globalization.NumberStyles.None, null, out prefix) || prefix > max))
        {
            return false;
        }

        for (var i = 0; i < bits.Length; i++)
        {
            var keep = Math.Clamp(prefix - (i * 8), 0, 8);
            bits[i] &= (byte)(0xFF << (8 - keep));
        }

        network = new IPNetwork(new IPAddress(bits), prefix);
        return true;
    }

    public PathEvidence Apply(PathEvidence evidence, Func<IReadOnlyList<AdapterFacts>?> readFacts)
    {
        if (IsEmpty || !evidence.HasPath)
        {
            return evidence;
        }

        var notes = new List<string>(evidence.Notes);
        if (Problems.Count > 0)
        {
            notes.AddRange(Problems);
            return Withhold(evidence, notes);
        }

        var facts = readFacts();
        if (facts is null)
        {
            notes.Add("Approved networks: the adapters could not be read: no permit");
            return Withhold(evidence, notes);
        }

        var tunLuids = evidence.Paths.OfType<VerifiedPath.Interface>().Select(p => p.Luid).ToHashSet();
        if (Local.Count > 0)
        {
            var atApproved = facts.Any(a => a.Up && a.Gateways.Count > 0 && !tunLuids.Contains(a.Luid)
                && a.IfType is not (AdapterFacts.SoftwareLoopback or AdapterFacts.PropVirtual or AdapterFacts.Tunnel)
                && a.Unicast.Any(ip => Local.Any(n => n.Contains(Plain(ip)))));
            if (!atApproved)
            {
                notes.Add($"Approved networks: no active adapter is on {Describe(Local)}: no permit ({ExitNote})");
                return Withhold(evidence, notes);
            }

            notes.Add($"Approved networks: on {Describe(Local)} ({ExitNote})");
        }

        var kept = evidence.Paths;
        if (Tun.Count > 0)
        {
            kept = evidence.Paths.Where(p => p is not VerifiedPath.Interface i
                || facts.Any(a => a.Luid == i.Luid && a.Unicast.Concat(a.Gateways).Any(ip => Tun.Any(n => n.Contains(Plain(ip)))))).ToList();
            var dropped = evidence.Paths.Count - kept.Count;
            notes.Add(dropped > 0
                ? $"Approved networks: {dropped} TUN path(s) not on {Describe(Tun)}: no permit for them"
                : $"Approved networks: TUN on {Describe(Tun)}");
        }

        if (kept.Count == 0)
        {
            return Withhold(evidence, notes);
        }

        return evidence with { Paths = kept, Fingerprint = evidence.Fingerprint + "|scope:" + Describe(Local) + ";" + Describe(Tun), Notes = notes };
    }

    private static IPAddress Plain(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    private static string Describe(IReadOnlyList<IPNetwork> networks) => string.Join(", ", networks);

    private static PathEvidence Withhold(PathEvidence evidence, List<string> notes) =>
        new([], string.Empty, evidence.Source, notes)
        {
            ExpiresUtc = evidence.ExpiresUtc,
            Withheld = [.. evidence.Withheld, WithheldReason.Policy],
            Dns = evidence.Dns,
        };
}
