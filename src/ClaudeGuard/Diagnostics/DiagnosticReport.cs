using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ClaudeGuard.Control;
using ClaudeGuard.Protection;

namespace ClaudeGuard.Diagnostics;

/// <summary>
/// <c>ClaudeGuard.exe --feedback-report [--out FILE]</c>: a report the user can read and paste into
/// feedback. It is built from the service's status, read from the control pipe or else the
/// status file, plus the read-only proxy observation that <c>--observe-proxy</c> already makes.
/// Fields are whitelisted. Addresses, networks, controller endpoints, user names and full
/// paths are removed: a path becomes its file name, and an IP address becomes [IPv4] or [IPv6].
/// It contains no chat content, tokens, subscriptions, node settings or browsing data, because
/// ClaudeGuard never reads them. It changes nothing.
/// </summary>
public static partial class DiagnosticReport
{
    public static async Task<int> RunAsync(string[] args, TextWriter output)
    {
        var text = await CollectAsync().ConfigureAwait(false);
        var outIndex = Array.FindIndex(args, a => string.Equals(a, "--out", StringComparison.OrdinalIgnoreCase));
        if (outIndex >= 0 && outIndex + 1 < args.Length)
        {
            File.WriteAllText(args[outIndex + 1], text);
            output.WriteLine($"Written to {args[outIndex + 1]}. Read it before you share it.");
        }
        else
        {
            output.WriteLine(text);
        }

        return 0;
    }

    /// <summary>Collects the report as indented JSON text (tray and CLI). Changes nothing.</summary>
    public static async Task<string> CollectAsync()
    {
        JsonNode? status = null;
        var source = "control pipe";
        try
        {
            var response = await ControlClient.SendAsync(new JsonObject { ["op"] = ControlProtocol.Status }, timeout: TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            status = response["status"];
        }
        catch (ControlException ex)
        {
            source = $"status file (control pipe: {Redact(ex.Message)})";
        }

        if (status is null)
        {
            try
            {
                status = File.Exists(ProtectionFiles.StatusPath) ? JsonNode.Parse(File.ReadAllText(ProtectionFiles.StatusPath)) : null;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                source = $"none ({ex.GetType().Name})";
            }
        }

        JsonNode? proxies = null;
        try
        {
            var observations = await Adapters.ProxyObserver.ObserveAsync(
                Adapters.SystemSnapshot.Take(), new Adapters.ControllerProbe(), Adapters.V2rayNClassifier.ReadSettingsFor, CancellationToken.None).ConfigureAwait(false);
            proxies = JsonSerializer.SerializeToNode(observations, new JsonSerializerOptions { Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } });
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            proxies = new JsonObject { ["error"] = ex.GetType().Name };
        }

        var report = Build(status, source, proxies, DateTime.UtcNow, Version(), Environment.OSVersion.Version.ToString());
        return report.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
    }

    public static string Version() =>
        typeof(DiagnosticReport).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "unknown";

    /// <summary>Pure: whitelists and redacts. Every value copied from the status passes through here.</summary>
    public static JsonObject Build(JsonNode? status, string source, JsonNode? proxies, DateTime nowUtc, string version, string osVersion)
    {
        var report = new JsonObject
        {
            ["report"] = "ClaudeGuard diagnostics (whitelisted fields; addresses and full paths removed)",
            ["version"] = version,
            ["windows"] = osVersion,
            ["takenUtc"] = nowUtc.ToString("o"),
            ["statusSource"] = source,
        };

        if (status is not null)
        {
            var utc = Str(status["utc"]);
            report["status"] = new JsonObject
            {
                ["state"] = Str(status["state"]),
                ["protectedNow"] = Bool(status["protectedNow"]),
                ["blockCause"] = Str(status["blockCause"]),
                ["ageSeconds"] = DateTime.TryParse(utc, null, System.Globalization.DateTimeStyles.RoundtripKind, out var t) ? (int)(nowUtc - t.ToUniversalTime()).TotalSeconds : null,
                ["held"] = status["hold"] is JsonObject,
                ["observe"] = status["observe"] is JsonObject o ? new JsonObject
                {
                    ["untilUtc"] = Str(o["untilUtc"]),
                    ["wouldPermit"] = Bool(o["wouldPermit"]),
                    ["wouldUse"] = Strings(o["wouldUse"]),
                    ["wouldBlockCause"] = Str(o["wouldBlockCause"]),
                    ["withheld"] = Strings(o["withheld"]),
                } : null,
                ["reason"] = Redact(Str(status["reason"])),
                ["paths"] = Strings(status["evidence"]?["paths"]),
                ["evidenceSource"] = Str(status["evidence"]?["source"]),
                ["evidenceNotes"] = Strings(status["evidence"]?["notes"]),
                ["dns"] = status["dns"] is JsonObject d ? new JsonObject
                {
                    ["verdict"] = Str(d["verdict"]),
                    ["otherInterfacesWithDns"] = d["otherInterfacesWithDns"] is JsonArray a ? a.Count : null, // a count, never the interfaces
                    ["coreBlocksDnsOutsideTun"] = Str(d["coreBlocksDnsOutsideTun"]),
                } : null,
                ["enforcement"] = status["enforcement"] is JsonObject e ? new JsonObject
                {
                    ["baseObjectsPresent"] = Bool(e["baseObjectsPresent"]),
                    ["allAppsBlocked"] = Bool(e["allAppsBlocked"]),
                    ["permits"] = Int(e["permits"]),
                    ["apps"] = new JsonArray([.. (e["apps"] as JsonArray ?? []).Select(app => (JsonNode)new JsonObject
                    {
                        ["file"] = FileName(Str(app?["path"])),
                        ["exists"] = Bool(app?["exists"]),
                        ["ipv4Blocked"] = Bool(app?["ipv4Blocked"]),
                        ["ipv6Blocked"] = Bool(app?["ipv6Blocked"]),
                        ["inboundBlocked"] = Bool(app?["inboundBlocked"]),
                    })]),
                } : null,
                ["problems"] = Strings(status["problems"]),
                ["notes"] = Strings(status["notes"]),
                ["settings"] = status["settings"] is JsonObject s ? new JsonObject
                {
                    ["require"] = Str(s["require"]),
                    ["clients"] = Strings(s["clients"]),
                    ["ruleCheck"] = Str(s["ruleCheck"]),
                    ["blockInbound"] = Bool(s["blockInbound"]),
                    ["customCore"] = string.IsNullOrEmpty(Str(s["customCore"]?["executable"])) ? "none" : "configured",
                    ["heartbeatMinutes"] = Int(s["heartbeatMinutes"]),
                    ["evidenceTtlSeconds"] = Int(s["evidenceTtlSeconds"]),
                    ["localNetworks"] = (s["localNetworks"] as JsonArray)?.Count ?? 0, // counts only
                    ["tunNetworks"] = (s["tunNetworks"] as JsonArray)?.Count ?? 0,
                    ["problem"] = Redact(Str(s["problem"])),
                } : null,
                ["runtime"] = status["runtime"] is JsonObject r ? new JsonObject
                {
                    ["gcHeapBytes"] = Long(r["gcHeapBytes"]),
                    ["allocatedBytes"] = Long(r["allocatedBytes"]),
                    ["gen2"] = Int(r["gen2"]),
                } : null,
            };
        }

        report["proxyClients"] = proxies is JsonArray list
            ? new JsonArray([.. list.Select(p => (JsonNode)new JsonObject
            {
                ["client"] = Str(p?["Client"]),
                ["clientVersion"] = Str(p?["ClientVersion"]),
                ["combination"] = Str(p?["Combination"]),
                ["verdict"] = Str(p?["Verdict"]),
                ["cores"] = new JsonArray([.. (p?["Cores"] as JsonArray ?? []).Select(c => (JsonNode)new JsonObject { ["name"] = Str(c?["Name"]), ["version"] = Str(c?["FileVersion"]) })]),
                ["tunAdapterUp"] = Bool(p?["TunAdapter"]?["Up"]),
                ["controller"] = p?["Controller"] is JsonObject c ? new JsonObject
                {
                    ["kind"] = Str(c["Kind"]),
                    ["version"] = Str(c["Version"]),
                    ["mode"] = Str(c["Mode"]),
                    ["tunEnabled"] = Bool(c["TunEnabled"]),
                    ["tunStrictRoute"] = Bool(c["TunStrictRoute"]),
                    ["globalSelection"] = Str(c["GlobalSelection"]),
                } : null,
                ["checked"] = Str(p?["Checked"]),
                ["facts"] = Strings(p?["Facts"]),
                ["unknowns"] = Strings(p?["Unknowns"]),
            })])
            : proxies is JsonObject err ? new JsonObject { ["error"] = Str(err["error"]) } : null;

        return report;
    }

    /// <summary>Removes full paths (file name kept), IPv4 and IPv6 addresses (with prefix lengths) and UNC paths.</summary>
    public static string? Redact(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        text = WindowsPath().Replace(text, m =>
        {
            var trail = m.Value.Length - m.Value.TrimEnd('.', ')', ':').Length; // sentence punctuation stays
            return FileName(m.Value[..^trail]) + m.Value[^trail..];
        });
        text = Ipv4().Replace(text, "[IPv4]");
        text = Ipv6().Replace(text, m => m.Value.Contains("::", StringComparison.Ordinal) || m.Value.Count(ch => ch == ':') >= 4 ? "[IPv6]" : m.Value);
        return text;
    }

    private static string FileName(string? path) =>
        string.IsNullOrEmpty(path) ? "" : path.TrimEnd('\\', '/').Split('\\', '/')[^1];

    private static string? Str(JsonNode? n) => n is JsonValue v ? v.ToString() : n?.ToJsonString();

    private static bool? Bool(JsonNode? n) => n is JsonValue v && v.TryGetValue<bool>(out var b) ? b : null;

    private static int? Int(JsonNode? n) => n is JsonValue v && v.TryGetValue<int>(out var i) ? i : null;

    private static long? Long(JsonNode? n) => n is JsonValue v && v.TryGetValue<long>(out var l) ? l : null;

    private static JsonArray Strings(JsonNode? n) => new([.. (n as JsonArray ?? []).Select(x => (JsonNode?)Redact(Str(x)))]);

    [GeneratedRegex(@"(?:[A-Za-z]:\\|\\\\)[^\s""'<>|;,]+(?: [^\s""'<>|;,\\]+(?=\\))*[^\s""'<>|;,]*")]
    private static partial Regex WindowsPath();

    [GeneratedRegex(@"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])")]
    private static partial Regex Ipv4();

    [GeneratedRegex(@"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%\d+)?(?:/\d{1,3})?(?![0-9A-Za-z:])")]
    private static partial Regex Ipv6();
}
