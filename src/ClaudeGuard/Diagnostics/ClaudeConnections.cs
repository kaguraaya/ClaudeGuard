using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using ClaudeGuard.Protection;
using ClaudeGuard.Wfp;
using ClaudeGuard.Wfp.Loopback;

namespace ClaudeGuard.Diagnostics;

/// <summary>A local network interface as the connection counts name it.</summary>
public sealed record InterfaceInfo(int? V4Index, int? V6Index, string Label, IReadOnlyList<IPAddress> Addresses);

/// <summary>
/// Which way Claude's own connections actually go (D-061): the ground truth that the
/// first-use data compares ClaudeGuard's decisions with. A wrong "would permit" shows as
/// Claude connections on an interface that is not the verified path; a wrong "would block"
/// shows as Claude working through the TUN or the proxy port while blocking was decided.
/// <para>
/// Read-only and passive: it reads the system's connection table (as <c>netstat -ano</c>
/// does) and keeps only connections owned by protected Claude executables, classified by
/// their LOCAL end: the interface the local address belongs to, or for a loopback
/// connection the local port it goes to. Remote addresses are never stored, counted by
/// value or passed on; no port is probed.
/// </para>
/// </summary>
public static class ClaudeConnections
{
    public const string VerifiedPrefix = "verified path: ";
    public const string OtherPrefix = "other interface: ";

    /// <summary>Counts by class. <see cref="OffPath"/>: established connections on an interface that is not the verified path.</summary>
    public sealed record Sample(int Processes, SortedDictionary<string, int> Established, SortedDictionary<string, int> Connecting, SortedDictionary<string, int> Udp)
    {
        public int OffPath => Established.Where(kv => kv.Key.StartsWith(OtherPrefix, StringComparison.Ordinal)).Sum(kv => kv.Value);

        public bool Empty => Established.Count == 0 && Connecting.Count == 0 && Udp.Count == 0;

        /// <summary>Changes when a class appears or disappears (not with every count change).</summary>
        public string Signature => $"{string.Join("|", Established.Keys)}#{string.Join("|", Connecting.Keys)}#{string.Join("|", Udp.Keys)}";

        public JsonObject ToJson() => new()
        {
            ["processes"] = Processes,
            ["established"] = Counts(Established),
            ["connecting"] = Counts(Connecting),
            ["udp"] = Counts(Udp),
            ["offPath"] = OffPath,
        };

        private static JsonObject Counts(SortedDictionary<string, int> d) => new(d.Select(kv => KeyValuePair.Create(kv.Key, (JsonNode?)kv.Value)));
    }

    /// <summary>Pure: classifies the rows owned by protected executables.</summary>
    public static Sample Classify(
        IReadOnlyList<ConnectionRow> rows,
        Func<int, string?> pathOfPid,
        IReadOnlySet<string> normalizedApps,
        IReadOnlyList<InterfaceInfo> interfaces,
        IReadOnlySet<int> verifiedIndexes,
        IReadOnlySet<ushort> proxyPorts)
    {
        var established = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var connecting = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var udp = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var processes = new HashSet<int>();
        foreach (var row in rows)
        {
            if (row.State is ConnState.Listen or ConnState.Other)
            {
                continue;
            }

            var path = pathOfPid(row.Pid);
            if (path is null || !normalizedApps.Contains(Normalize(path)))
            {
                continue;
            }

            processes.Add(row.Pid);
            var local = row.Local.IsIPv4MappedToIPv6 ? row.Local.MapToIPv4() : row.Local;
            string cls;
            if (IPAddress.IsLoopback(local))
            {
                cls = row.State == ConnState.Udp ? "loopback (udp)"
                    : row.LoopbackRemotePort is { } port && proxyPorts.Contains(port) ? $"loopback: verified proxy port {port}"
                    : row.LoopbackRemotePort is { } other ? $"loopback: port {other}"
                    : "loopback: inbound";
            }
            else if (local.Equals(IPAddress.Any) || local.Equals(IPAddress.IPv6Any))
            {
                cls = "not bound to an interface yet";
            }
            else
            {
                var iface = interfaces.FirstOrDefault(i => i.Addresses.Any(a => a.Equals(local)));
                if (iface is null)
                {
                    cls = "unknown interface";
                }
                else
                {
                    var index = local.AddressFamily == AddressFamily.InterNetwork ? iface.V4Index : iface.V6Index;
                    cls = (index is { } ix && verifiedIndexes.Contains(ix) ? VerifiedPrefix : OtherPrefix) + iface.Label;
                }
            }

            var target = row.State switch { ConnState.Established => established, ConnState.SynSent => connecting, _ => udp };
            target[cls] = target.GetValueOrDefault(cls) + 1;
        }

        return new Sample(processes.Count, established, connecting, udp);
    }

    public static string Normalize(string path)
    {
        try
        {
            return AppEgressPolicy.NormalizePath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return path.ToUpperInvariant();
        }
    }

    /// <summary>The machine's interfaces with a label: type, adapter description, and whether it holds the default route.</summary>
    public static IReadOnlyList<InterfaceInfo> ReadInterfaces()
    {
        var result = new List<InterfaceInfo>();
        var defaultIndex = Interop.IpHelper.GetDefaultRouteInterfaceIndex();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                var props = nic.GetIPProperties();
                int? v4 = null, v6 = null;
                try
                {
                    v4 = props.GetIPv4Properties()?.Index;
                }
                catch (NetworkInformationException)
                {
                }

                try
                {
                    v6 = props.GetIPv6Properties()?.Index;
                }
                catch (NetworkInformationException)
                {
                }

                var label = $"{nic.NetworkInterfaceType} '{nic.Description}'" + (v4 is { } i && i == defaultIndex ? " [default route]" : "");
                result.Add(new InterfaceInfo(v4, v6, label, [.. props.UnicastAddresses.Select(u => u.Address)]));
            }
            catch (NetworkInformationException)
            {
            }
        }

        return result;
    }
}

/// <summary>
/// Samples Claude's connections every 10 s in observe mode and every 30 s otherwise (only
/// while a protected executable has connections), and writes a timeline event when the
/// set of classes changes, and at most every 5 minutes while Claude has connections.
/// Cost: one connection-table read per sample and one process lookup per new PID.
/// </summary>
public sealed class ClaudeConnectionSampler(
    Func<IReadOnlyCollection<string>> apps,
    Func<ProtectionStatus?> status,
    Action<string> warn)
{
    public static readonly TimeSpan SummaryInterval = TimeSpan.FromMinutes(5);

    private readonly Dictionary<int, string?> _paths = [];
    private IReadOnlyList<InterfaceInfo>? _interfaces;
    private string _lastSignature = "";
    private DateTime _lastWrittenUtc;
    private DateTime _lastSuspectUtc;
    private int _tick;

    public void InterfacesChanged() => _interfaces = null;

    /// <summary>Called with every sample (the incident tracker watches off-path connections).</summary>
    public Action<ClaudeConnections.Sample, ProtectionStatus>? OnSample { get; init; }

    /// <summary>Called every 10 s; samples every tick in observe mode, every third tick otherwise.</summary>
    public void Tick()
    {
        var current = status();
        var observing = current?.Evidence.Observed is not null;
        if (!observing && _tick++ % 3 != 0)
        {
            return;
        }

        var appSet = apps().Select(ClaudeConnections.Normalize).ToHashSet(StringComparer.Ordinal);
        if (appSet.Count == 0 || current is null)
        {
            return;
        }

        var rows = ListenerTable.ReadConnections();
        var seen = rows.Select(r => r.Pid).ToHashSet();
        foreach (var gone in _paths.Keys.Where(p => !seen.Contains(p)).ToList())
        {
            _paths.Remove(gone);
        }

        string? PathOf(int pid)
        {
            if (!_paths.TryGetValue(pid, out var path))
            {
                _paths[pid] = path = ListenerTable.ProcessImage(pid).Path;
            }

            return path;
        }

        var paths = current.Evidence.Observed is { } o ? o.WouldPaths : current.Evidence.Paths;
        var verified = paths.OfType<VerifiedPath.Interface>().Select(i => Interop.IpHelper.IndexOfLuid(i.Luid)).OfType<int>().ToHashSet();
        var proxyPorts = paths.OfType<VerifiedPath.LoopbackProxy>().Select(p => p.Port).ToHashSet();
        _interfaces ??= ClaudeConnections.ReadInterfaces();
        var sample = ClaudeConnections.Classify(rows, PathOf, appSet, _interfaces, verified, proxyPorts);
        if (sample.Established.ContainsKey("unknown interface"))
        {
            _interfaces = ClaudeConnections.ReadInterfaces(); // an address appeared since the last read
            sample = ClaudeConnections.Classify(rows, PathOf, appSet, _interfaces, verified, proxyPorts);
        }

        OnSample?.Invoke(sample, current);
        var now = DateTime.UtcNow;
        var wouldPermit = current.Evidence.Observed?.WouldPermit;
        if (sample.Signature != _lastSignature || (!sample.Empty && now - _lastWrittenUtc >= SummaryInterval))
        {
            var fields = sample.ToJson();
            fields["state"] = current.State.ToString();
            fields["wouldPermit"] = wouldPermit;
            Timeline.Write("conn", fields);
            _lastSignature = sample.Signature;
            _lastWrittenUtc = now;
        }

        // Claude connected outside the verified path while ClaudeGuard permits (or would): the
        // case that must never happen. Recorded (at most once a minute) and logged.
        var permitting = current.State == ProtectionState.PathPermitted || wouldPermit == true;
        if (permitting && sample.OffPath > 0 && now - _lastSuspectUtc >= TimeSpan.FromMinutes(1))
        {
            _lastSuspectUtc = now;
            var classes = string.Join("; ", sample.Established.Keys.Where(k => k.StartsWith(ClaudeConnections.OtherPrefix, StringComparison.Ordinal)));
            Timeline.Write("suspect", new JsonObject
            {
                ["what"] = "Claude connections outside the verified path while ClaudeGuard " + (wouldPermit == true ? "would permit" : "permits"),
                ["count"] = sample.OffPath,
                ["classes"] = classes,
                ["state"] = current.State.ToString(),
            });
            warn($"Claude has {sample.OffPath} connection(s) outside the verified path while {(wouldPermit == true ? "observe mode would permit" : "permitted")}: {classes}");
        }
    }
}
