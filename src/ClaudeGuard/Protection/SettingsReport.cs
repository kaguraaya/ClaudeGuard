using System.Text.Json.Serialization;

namespace ClaudeGuard.Protection;

/// <summary>
/// The settings in force, as the status reports them (file, control pipe, CLI). Only
/// values the user set through ClaudeGuard or appsettings.json: no secrets exist among them
/// (a controller with a secret is refused, never configured). camelCase like the rest of
/// the status document.
/// </summary>
public sealed record SettingsReport(
    [property: JsonPropertyName("require")] string Require,
    [property: JsonPropertyName("clients")] IReadOnlyList<string> Clients,
    [property: JsonPropertyName("ruleCheck")] string RuleCheck,
    [property: JsonPropertyName("blockInbound")] bool BlockInbound,
    [property: JsonPropertyName("customCore")] CustomCoreReport CustomCore,
    [property: JsonPropertyName("heartbeatMinutes")] int HeartbeatMinutes,
    [property: JsonPropertyName("evidenceTtlSeconds")] int EvidenceTtlSeconds,
    [property: JsonPropertyName("chosen")] IReadOnlyList<string> Chosen,
    [property: JsonPropertyName("problem")] string? Problem)
{
    /// <summary>Approved local networks (CIDR, as configured: the user's own entries, no adapter address).</summary>
    [JsonPropertyName("localNetworks")]
    public IReadOnlyList<string> LocalNetworks { get; init; } = [];

    /// <summary>Approved TUN networks (CIDR, as configured).</summary>
    [JsonPropertyName("tunNetworks")]
    public IReadOnlyList<string> TunNetworks { get; init; } = [];

    public static SettingsReport From(ProtectionOptions effective, UserSettingsSnapshot user) => new(
        effective.Path.Require,
        [.. effective.Path.Clients],
        effective.Path.RuleCheck,
        effective.BlockInbound,
        new CustomCoreReport(
            effective.Path.CustomCore.Name,
            effective.Path.CustomCore.Executable,
            effective.Path.CustomCore.Controller,
            effective.Path.CustomCore.TunAdapter,
            [.. effective.Path.CustomCore.ProxyPorts]),
        effective.HeartbeatMinutes,
        effective.Path.EvidenceTtlSeconds,
        user.Chosen,
        user.Problem)
    {
        LocalNetworks = [.. effective.Path.LocalNetworks],
        TunNetworks = [.. effective.Path.TunNetworks],
    };
}

public sealed record CustomCoreReport(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("executable")] string Executable,
    [property: JsonPropertyName("controller")] string Controller,
    [property: JsonPropertyName("tunAdapter")] string? TunAdapter,
    [property: JsonPropertyName("proxyPorts")] IReadOnlyList<ushort> ProxyPorts);
