using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ClaudeGuard.Adapters;

/// <summary>
/// Optional rule-level check (S3c, Protection:Path:RuleCheck, default Off): do the proxy
/// core's rules send a protected app's connections DIRECT although the core as a whole
/// proxies? A TUN or local proxy port is then no protection for that app: the core itself
/// carries Claude's traffic out of the physical adapter.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<RuleCheckMode>))]
public enum RuleCheckMode
{
    /// <summary>Not checked (default). The status says "rule-level DIRECT: not checked".</summary>
    Off,
    /// <summary>Checked and reported; permits are not changed.</summary>
    Warn,
    /// <summary>Checked; a protected app seen going DIRECT loses the path until the rules change.</summary>
    Block,
}

public static class RuleCheckModes
{
    public static RuleCheckMode Parse(string? value) =>
        Enum.TryParse<RuleCheckMode>(value, ignoreCase: true, out var m) && Enum.IsDefined(m) ? m : RuleCheckMode.Off;
}

/// <summary>What the check needs from the service: which executables are protected, and who owns a local socket.</summary>
public sealed record RuleCheckRequest(
    IReadOnlySet<string> ProtectedPaths,
    Func<IReadOnlyList<LocalEndpoint>> LocalEndpoints,
    Func<int, string?> ImagePath)
{
    /// <summary>Also fingerprint the core's rules (type, payload, target only) even if nothing goes DIRECT now.</summary>
    public bool WantRulesFingerprint { get; init; }

    /// <summary>
    /// Native ("\Device\HarddiskVolumeN\...") to Win32 path; older Mihomo (≤ v1.16) and
    /// sing-box (v1.8) report native paths. Called at most once per distinct path; null = untranslatable.
    /// </summary>
    public Func<string, string?> NativeToWin32 { get; init; } = _ => null;

    /// <summary>The service's translation, built once per check from the system's DOS device map.</summary>
    public static Func<string, string?> SystemNativeToWin32()
    {
        IReadOnlyDictionary<string, string>? map = null;
        return path => ClaudeGuard.Wfp.Loopback.ListenerTable.NativeToWin32(path, map ??= ClaudeGuard.Wfp.Loopback.ListenerTable.DosDeviceMap());
    }
}

/// <summary>A local TCP or UDP endpoint and its owning process (from the system's own tables).</summary>
public readonly record struct LocalEndpoint(IPAddress Address, ushort Port, bool Udp, int Pid);

/// <summary>
/// Result of one rule check: counts only. No destination, host, node or rule text is kept;
/// <see cref="RulesFingerprint"/> is a hash used to notice that the rules changed.
/// </summary>
public sealed record RuleCheckFact(
    int Examined,
    int Protected,
    int ByPath,
    int BySocket,
    int Direct,
    int Proxied,
    int Unknown,
    string? RulesFingerprint,
    string? Problem)
{
    public static RuleCheckFact Failed(string problem) => new(0, 0, 0, 0, 0, 0, 0, null, problem);

    public string Describe() => Problem is not null
        ? $"rule check failed: {Problem}"
        : $"rule check: {Protected} protected connection(s) of {Examined} (by path {ByPath}, by socket {BySocket}): {Direct} DIRECT, {Proxied} proxied, {Unknown} unknown";
}

/// <summary>
/// Whitelisted streaming parse of a Clash-compatible <c>/connections</c> response (Mihomo
/// and sing-box share the shape). Per connection only <c>metadata.processPath</c>,
/// <c>metadata.sourceIP</c>, <c>metadata.sourcePort</c>, <c>metadata.network</c> and the
/// first entry of <c>chains</c> (the outbound that carries it, in both cores) are looked
/// at; hosts, destinations, rules and every other field are skipped unread.
/// </summary>
public static class ConnectionsJson
{
    private static readonly JsonReaderOptions Options = new() { MaxDepth = 16 };

    public readonly record struct Seen(string? ProcessPath, IPAddress? SourceIp, ushort SourcePort, bool Udp);

    /// <summary>
    /// Calls <paramref name="isProtected"/> for every connection; returns how many were
    /// examined and, for the protected ones, the count per carrying outbound name. The names
    /// are only used to ask the core for that outbound's type and are not kept.
    /// </summary>
    public static (int Examined, Dictionary<string, int> Leaves, int ByPath, int BySocket)? Parse(
        ReadOnlySpan<byte> json, Func<Seen, (bool Protected, bool ByPath)> isProtected)
    {
        var leaves = new Dictionary<string, int>(StringComparer.Ordinal);
        int examined = 0, byPath = 0, bySocket = 0;
        try
        {
            var r = new Utf8JsonReader(json, Options);
            if (!r.Read() || r.TokenType != JsonTokenType.StartObject) return null;
            var sawConnections = false;
            while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
            {
                if (!r.ValueTextEquals("connections"u8))
                {
                    r.Read();
                    r.Skip();
                    continue;
                }

                sawConnections = true;
                r.Read();
                if (r.TokenType == JsonTokenType.Null) continue; // Mihomo with no connections
                if (r.TokenType != JsonTokenType.StartArray) return null;
                while (r.Read() && r.TokenType == JsonTokenType.StartObject)
                {
                    var (seen, leaf) = ReadConnection(ref r);
                    examined++;
                    var (prot, viaPath) = isProtected(seen);
                    if (!prot) continue;
                    if (viaPath) byPath++; else bySocket++;
                    var key = leaf ?? string.Empty;
                    leaves[key] = leaves.GetValueOrDefault(key) + 1;
                }
            }

            return sawConnections ? (examined, leaves, byPath, bySocket) : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static (Seen, string?) ReadConnection(ref Utf8JsonReader r)
    {
        string? path = null, leaf = null;
        IPAddress? ip = null;
        ushort port = 0;
        var udp = false;
        while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
        {
            if (r.ValueTextEquals("metadata"u8))
            {
                r.Read();
                if (r.TokenType != JsonTokenType.StartObject) { r.Skip(); continue; }
                while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
                {
                    var which = r.ValueTextEquals("processPath"u8) ? 1 : r.ValueTextEquals("sourceIP"u8) ? 2 : r.ValueTextEquals("sourcePort"u8) ? 3 : r.ValueTextEquals("network"u8) ? 4 : 0;
                    r.Read();
                    if (which == 0) { r.Skip(); continue; }
                    if (which == 3 && r.TokenType == JsonTokenType.Number && r.TryGetUInt16(out var n)) { port = n; continue; }
                    if (r.TokenType != JsonTokenType.String) { r.Skip(); continue; }
                    switch (which)
                    {
                        case 1: path = r.GetString(); break;
                        case 2: ip = IPAddress.TryParse(r.GetString(), out var a) ? a : null; break;
                        case 3: port = ushort.TryParse(r.GetString(), out var p) ? p : (ushort)0; break;
                        case 4: udp = r.ValueTextEquals("udp"u8) || r.ValueTextEquals("UDP"u8); break;
                    }
                }
            }
            else if (r.ValueTextEquals("chains"u8))
            {
                r.Read();
                if (r.TokenType != JsonTokenType.StartArray) { r.Skip(); continue; }
                while (r.Read() && r.TokenType != JsonTokenType.EndArray)
                {
                    if (leaf is null && r.TokenType == JsonTokenType.String) leaf = r.GetString(); else r.Skip();
                }
            }
            else
            {
                r.Read();
                r.Skip();
            }
        }

        return (new Seen(path, ip, port, udp), leaf);
    }

    /// <summary>
    /// SHA-256 over each rule's type, payload and target (proxy) from <c>/rules</c>; hit
    /// counters, sizes and every other field are ignored so the hash only changes when the
    /// rules do. The rule text itself is never kept.
    /// </summary>
    public static string? RulesFingerprint(ReadOnlySpan<byte> json)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var count = 0;
        try
        {
            var r = new Utf8JsonReader(json, Options);
            if (!r.Read() || r.TokenType != JsonTokenType.StartObject) return null;
            while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
            {
                if (!r.ValueTextEquals("rules"u8)) { r.Read(); r.Skip(); continue; }
                r.Read();
                if (r.TokenType == JsonTokenType.Null) continue;
                if (r.TokenType != JsonTokenType.StartArray) return null;
                while (r.Read() && r.TokenType == JsonTokenType.StartObject)
                {
                    count++;
                    while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
                    {
                        var keep = r.ValueTextEquals("type"u8) ? (byte)1 : r.ValueTextEquals("payload"u8) ? (byte)2 : r.ValueTextEquals("proxy"u8) ? (byte)3 : (byte)0;
                        r.Read();
                        if (keep == 0 || r.TokenType != JsonTokenType.String) { r.Skip(); continue; }
                        hash.AppendData([keep]);
                        hash.AppendData(r.HasValueSequence ? System.Buffers.BuffersExtensions.ToArray(r.ValueSequence) : r.ValueSpan);
                    }

                    hash.AppendData([0]);
                }
            }
        }
        catch (JsonException)
        {
            return null;
        }

        return $"{count}:{Convert.ToHexString(hash.GetHashAndReset())[..16]}";
    }

    /// <summary>sing-box appends " (user)" or " (uid)" to the path; the executable path is what counts.</summary>
    public static string? NormalizeProcessPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var p = path.Trim();
        if (p.EndsWith(')') && !p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            var i = p.LastIndexOf(" (", StringComparison.Ordinal);
            if (i > 0) p = p[..i];
        }

        return p;
    }
}

/// <summary>Decides whether a connection belongs to a protected app: by the core's process path, else by its local socket.</summary>
public sealed class ProtectedConnectionMatcher(RuleCheckRequest request)
{
    private ILookup<(IPAddress, ushort, bool), int>? _endpoints;
    private readonly Dictionary<int, bool> _pidIsProtected = [];

    public (bool Protected, bool ByPath) Match(ConnectionsJson.Seen c)
    {
        var path = Win32(ConnectionsJson.NormalizeProcessPath(c.ProcessPath));
        if (path is not null)
        {
            // The core attributed the process to a path we can compare: authoritative.
            return (request.ProtectedPaths.Contains(path), true);
        }

        // No attribution, or a path in a form we cannot compare (never read as "not protected"):

        if (c.SourceIp is null || c.SourcePort == 0)
        {
            return (false, false);
        }

        // No attribution (Mihomo find-process-mode off/strict, sing-box without find_process):
        // the connection's source is the app's own socket (TUN) or its loopback client socket.
        _endpoints ??= request.LocalEndpoints().ToLookup(e => (Normalize(e.Address), e.Port, e.Udp), e => e.Pid);
        foreach (var pid in _endpoints[(Normalize(c.SourceIp), c.SourcePort, c.Udp)])
        {
            if (!_pidIsProtected.TryGetValue(pid, out var yes))
            {
                var image = request.ImagePath(pid);
                _pidIsProtected[pid] = yes = image is not null && request.ProtectedPaths.Contains(image);
            }

            if (yes)
            {
                return (true, false);
            }
        }

        return (false, false);
    }

    private static IPAddress Normalize(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;

    private readonly Dictionary<string, string?> _translated = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>A comparable Win32 path ("C:\..." or "\\server\share\..."), or null.</summary>
    private string? Win32(string? path)
    {
        if (path is null)
        {
            return null;
        }

        if (path.Length > 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\')
        {
            return path;
        }

        if (path.StartsWith(@"\\?\", StringComparison.Ordinal) && path.Length > 7 && path[5] == ':')
        {
            return path[4..];
        }

        if (path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            if (!_translated.TryGetValue(path, out var win32))
            {
                _translated[path] = win32 = request.NativeToWin32(path);
            }

            return win32;
        }

        return null;
    }
}

/// <summary>"Retry" for a Block-mode latch: a marker file the CLI touches; the service compares its time.</summary>
public static class RuleCheckRetry
{
    public static string MarkerPath => Path.Combine(ClaudeGuard.Protection.ProtectionFiles.Directory, "rule-check-retry");

    public static DateTime? RequestedUtc()
    {
        try
        {
            return File.Exists(MarkerPath) ? File.GetLastWriteTimeUtc(MarkerPath) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public static void Request()
    {
        Directory.CreateDirectory(ClaudeGuard.Protection.ProtectionFiles.Directory);
        File.WriteAllText(MarkerPath, DateTime.UtcNow.ToString("o"));
        File.SetLastWriteTimeUtc(MarkerPath, DateTime.UtcNow);
    }
}

/// <summary><c>--check-rules</c>: the rule check once, against an explicitly named controller (diagnostics and CI).</summary>
public static class RuleCheckProbeCli
{
    public static async Task<int> RunAsync(string[] args, TextWriter output)
    {
        var apps = new List<string>();
        int? corePid = null;
        (int Pid, ushort Port)? loopback = null;
        for (var i = 0; i < args.Length - 1; i++)
        {
            switch (args[i].ToLowerInvariant())
            {
                case "--app": apps.Add(Path.GetFullPath(args[i + 1])); break;
                case "--core-pid" when int.TryParse(args[i + 1], out var p): corePid = p; break;
                case "--loopback" when args[i + 1].Split(':') is [var a, var b] && int.TryParse(a, out var lp) && ushort.TryParse(b, out var port): loopback = (lp, port); break;
            }
        }

        if (apps.Count == 0 || (corePid is null && loopback is null))
        {
            output.WriteLine("Usage: ClaudeGuard.exe --check-rules --app <exe> [--app <exe>...] (--core-pid <pid> | --loopback <pid>:<port>)");
            return 2;
        }

        var request = new RuleCheckRequest(
            apps.ToHashSet(StringComparer.OrdinalIgnoreCase),
            () => ClaudeGuard.Wfp.Loopback.ListenerTable.ReadLocalEndpoints().Select(e => new LocalEndpoint(e.Address, e.Port, e.Udp, e.Pid)).ToList(),
            pid => ClaudeGuard.Wfp.Loopback.ListenerTable.ProcessImage(pid).Path)
        {
            WantRulesFingerprint = true,
            NativeToWin32 = RuleCheckRequest.SystemNativeToWin32(),
        };
        var probe = new ControllerProbe();
        var (fact, problem) = loopback is { } l
            ? await probe.QueryLoopbackApiAsync(l.Pid, l.Port, CancellationToken.None, request).ConfigureAwait(false)
            : await probe.QueryMihomoPipeAsync(new HashSet<int> { corePid!.Value }, CancellationToken.None, request).ConfigureAwait(false);
        output.WriteLine(System.Text.Json.JsonSerializer.Serialize(new
        {
            controller = fact is null ? null : new { fact.Kind, fact.Version, fact.Mode, routesThroughProxy = fact.RoutesThroughProxy },
            rules = fact?.Rules,
            problem,
            note = "Read-only. Counts only: no host, destination, node or rule text is kept.",
        }, new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
        return fact?.Rules is { Problem: null } ? 0 : 3;
    }
}
