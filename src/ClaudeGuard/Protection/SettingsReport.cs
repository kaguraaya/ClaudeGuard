namespace ClaudeGuard.Protection;

/// <summary>
/// The settings in force, as the status reports them (file, control pipe, CLI). Only
/// values the user set through ClaudeGuard or appsettings.json: no secrets exist among them
/// (a controller with a secret is refused, never configured).
/// </summary>
public sealed record SettingsReport(
    string Require,
    IReadOnlyList<string> Clients,
    string RuleCheck,
    bool BlockInbound,
    CustomCoreReport CustomCore,
    int HeartbeatMinutes,
    int EvidenceTtlSeconds,
    IReadOnlyList<string> Chosen,
    string? Problem)
{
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
        user.Problem);
}

public sealed record CustomCoreReport(string Name, string Executable, string Controller, string? TunAdapter, IReadOnlyList<ushort> ProxyPorts);
