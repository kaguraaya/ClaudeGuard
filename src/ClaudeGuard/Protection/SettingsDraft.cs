using System.Text.Json.Nodes;

namespace ClaudeGuard.Protection;

/// <summary>
/// The settings window's model: what the service reports (status "settings") and what the
/// user picked. <see cref="Assignments"/> turns the difference into <c>--settings set</c>
/// arguments, so the window changes only what the user changed, in one elevated call, and
/// every value goes through the same checks as the CLI.
/// </summary>
public sealed record SettingsDraft(
    string Require,
    IReadOnlyList<string> Clients,
    string RuleCheck,
    bool BlockInbound,
    string CoreName,
    string CoreExecutable,
    string CoreController,
    string CoreTun,
    string CorePorts,
    int HeartbeatMinutes,
    IReadOnlyList<string> Chosen,
    string? Problem)
{
    /// <summary>Approved local networks, comma separated (empty = not checked).</summary>
    public string LocalNetworks { get; init; } = "";

    /// <summary>Approved TUN networks, comma separated (empty = not checked).</summary>
    public string TunNetworks { get; init; } = "";

    /// <summary>True when the user has not chosen the network form yet (the tray then offers the choice once).</summary>
    public bool NetworkFormUnchosen => !Chosen.Contains(UserSettings.RequireKey);

    /// <summary>Clients approved: empty = all.</summary>
    public bool AllClients => Clients.Count == 0 || PathPolicy.KnownClients.All(k => Clients.Contains(k, StringComparer.OrdinalIgnoreCase));

    /// <summary>From the status document's "settings" object (the service's SettingsReport); null when absent (an older service).</summary>
    public static SettingsDraft? FromStatus(JsonNode? settings)
    {
        if (settings is not JsonObject s)
        {
            return null;
        }

        static string Text(JsonNode? n, string fallback = "") => n is JsonValue v && v.TryGetValue<string>(out var t) ? t : fallback;
        static IReadOnlyList<string> List(JsonNode? n) => n is JsonArray a ? a.Select(x => Text(x)).Where(x => x.Length > 0).ToList() : [];
        var core = s["customCore"] as JsonObject;
        var ports = core?["proxyPorts"] is JsonArray p ? string.Join(",", p.Select(x => x is JsonValue v && v.TryGetValue<int>(out var i) ? i.ToString(System.Globalization.CultureInfo.InvariantCulture) : "").Where(x => x.Length > 0)) : "";
        return new SettingsDraft(
            Text(s["require"], "Any"),
            List(s["clients"]),
            Text(s["ruleCheck"], "Off"),
            s["blockInbound"] is JsonValue b && b.TryGetValue<bool>(out var inbound) && inbound,
            Text(core?["name"], "Custom"),
            Text(core?["executable"]),
            Text(core?["controller"]),
            Text(core?["tunAdapter"]),
            ports,
            s["heartbeatMinutes"] is JsonValue h && h.TryGetValue<int>(out var hb) ? hb : 0,
            List(s["chosen"]),
            s["problem"] is JsonValue pr && pr.TryGetValue<string>(out var problem) ? problem : null)
        {
            LocalNetworks = string.Join(",", List(s["localNetworks"])),
            TunNetworks = string.Join(",", List(s["tunNetworks"])),
        };
    }

    /// <summary>
    /// The <c>key=value</c> arguments that turn <paramref name="current"/> into
    /// <paramref name="desired"/>. A network form picked for the first time is written even
    /// when it equals the default, so the choice is recorded.
    /// </summary>
    public static IReadOnlyList<string> Assignments(SettingsDraft current, SettingsDraft desired)
    {
        var list = new List<string>();
        if (!string.Equals(current.Require, desired.Require, StringComparison.OrdinalIgnoreCase) || current.NetworkFormUnchosen && !desired.NetworkFormUnchosen)
        {
            list.Add($"require={desired.Require.ToLowerInvariant()}");
        }

        if (current.AllClients != desired.AllClients || !desired.AllClients && !current.Clients.Order(StringComparer.OrdinalIgnoreCase).SequenceEqual(desired.Clients.Order(StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase))
        {
            list.Add(desired.AllClients ? "clients=all" : $"clients={string.Join(",", desired.Clients)}");
        }

        if (!string.Equals(current.RuleCheck, desired.RuleCheck, StringComparison.OrdinalIgnoreCase))
        {
            list.Add($"rule-check={desired.RuleCheck.ToLowerInvariant()}");
        }

        if (current.BlockInbound != desired.BlockInbound)
        {
            list.Add($"block-inbound={(desired.BlockInbound ? "on" : "off")}");
        }

        if (current.HeartbeatMinutes != desired.HeartbeatMinutes)
        {
            list.Add(desired.HeartbeatMinutes <= 0 ? "heartbeat=off" : $"heartbeat={desired.HeartbeatMinutes}");
        }

        if (Normalize(current.LocalNetworks) != Normalize(desired.LocalNetworks))
        {
            list.Add($"local-networks={(Normalize(desired.LocalNetworks) is { Length: > 0 } local ? local : "none")}");
        }

        if (Normalize(current.TunNetworks) != Normalize(desired.TunNetworks))
        {
            list.Add($"tun-networks={(Normalize(desired.TunNetworks) is { Length: > 0 } tun ? tun : "none")}");
        }

        var coreChanged = current.CoreName != desired.CoreName || current.CoreExecutable != desired.CoreExecutable
            || current.CoreController != desired.CoreController || current.CoreTun != desired.CoreTun
            || Normalize(current.CorePorts) != Normalize(desired.CorePorts);
        if (coreChanged)
        {
            if (string.IsNullOrWhiteSpace(desired.CoreExecutable))
            {
                list.Add("custom-core=off");
            }
            else
            {
                list.Add($"custom-core.name={desired.CoreName.Trim()}");
                list.Add($"custom-core.executable={desired.CoreExecutable.Trim()}");
                list.Add($"custom-core.controller={desired.CoreController.Trim()}");
                list.Add($"custom-core.tun={desired.CoreTun.Trim()}");
                list.Add($"custom-core.ports={Normalize(desired.CorePorts)}");
            }
        }

        return list;
    }

    private static string Normalize(string ports) =>
        string.Join(",", ports.Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

    /// <summary>Whether the service now reports what was asked (the window says "applied" only then).</summary>
    public static bool Matches(SettingsDraft reported, SettingsDraft desired) =>
        Assignments(reported with { Chosen = desired.Chosen }, desired).Count == 0;
}
