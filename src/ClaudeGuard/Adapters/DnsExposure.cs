using ClaudeGuard.Wfp;

namespace ClaudeGuard.Adapters;

/// <summary>One interface as far as the DNS check needs it (no addresses).</summary>
public sealed record DnsInterfaceFact(uint IfIndex, bool Up, bool Loopback, int DnsServers);

/// <summary>
/// D-025, read-only: whether the names Claude looks up can reach DNS servers outside the
/// verified path. The Windows DNS Client service (not Claude) sends system lookups, to the
/// DNS servers of every interface, whatever the route; ClaudeGuard's per-app blocks do not
/// cover it. This changes nothing; it says what was seen.
/// </summary>
public sealed record DnsExposure(string Verdict, int OtherInterfacesWithDns, bool? CoreBlocksDnsOutsideTun, string Note)
{
    public const string Unknown = "unknown";
    public const string NoOtherDnsServers = "no-other-dns-servers";
    public const string CoreBlocksDns = "core-blocks-dns-outside-tun";
    public const string NamesMayLeak = "names-may-leak";
}

public static class DnsExposureCheck
{
    public static DnsExposure Assess(
        IReadOnlyList<ProxyObservation> observations,
        IReadOnlyList<VerifiedPath> paths,
        IReadOnlyList<DnsInterfaceFact>? interfaces,
        Func<uint, ulong> indexToLuid)
    {
        if (interfaces is null)
        {
            return new DnsExposure(DnsExposure.Unknown, 0, null, "DNS: the interfaces' DNS servers could not be read; not checked.");
        }

        var tunLuids = paths.OfType<VerifiedPath.Interface>().Select(p => p.Luid).ToHashSet();
        var others = interfaces.Count(i => i.Up && !i.Loopback && i.DnsServers > 0 && !tunLuids.Contains(indexToLuid(i.IfIndex)));

        // Does the core whose TUN is permitted block DNS outside it? Mihomo reports strict-route
        // and dns-hijack; with both, sing-tun's Windows filters block port-53 DNS on other
        // interfaces (DoH/DoT sent by Windows itself are not covered).
        bool? coreBlocks = null;
        if (tunLuids.Count > 0)
        {
            var tunCores = observations.Where(o => o.Verdict == PathVerdict.TunUp && o.TunAdapter is { } t && tunLuids.Contains(indexToLuid(t.IfIndex))).ToList();
            if (tunCores.Count > 0 && tunCores.All(o => o.Controller is { TunStrictRoute: true, TunDnsHijack: true }))
            {
                coreBlocks = true;
            }
            else if (tunCores.Any(o => o.Controller is { TunStrictRoute: false } or { TunDnsHijack: false }))
            {
                coreBlocks = false;
            }
        }

        if (others == 0)
        {
            return new DnsExposure(DnsExposure.NoOtherDnsServers, 0, coreBlocks, "DNS: no interface outside the verified path has DNS servers.");
        }

        if (coreBlocks == true)
        {
            return new DnsExposure(DnsExposure.CoreBlocksDns, others, true,
                $"DNS: {others} other interface(s) have DNS servers, but the TUN core blocks plain DNS outside the TUN (strict route with DNS hijack). DNS over HTTPS/TLS sent by Windows itself is not covered.");
        }

        var how = coreBlocks == false
            ? "The TUN core's strict route or DNS hijack is off."
            : tunLuids.Count == 0 ? "No TUN is permitted (local proxy port or blocked): apps that resolve names themselves use the Windows DNS Client."
            : "Whether the TUN core blocks DNS outside the TUN is not reported (v2rayN / sing-box).";
        return new DnsExposure(DnsExposure.NamesMayLeak, others, coreBlocks,
            $"DNS: the Windows DNS Client may send the names Claude looks up to DNS servers on {others} interface(s) outside the verified path (names only; connections stay blocked or on the path). {how} "
            + "Clash Verge Rev / Mihomo: TUN strict route with DNS hijack prevents this. Not yet measured on a real machine (D-025).");
    }
}
