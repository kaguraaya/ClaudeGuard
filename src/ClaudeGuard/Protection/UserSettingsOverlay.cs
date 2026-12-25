using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace ClaudeGuard.Protection;

/// <summary>
/// Puts the user's choices (<see cref="UserSettings"/>, admin-only file) over
/// appsettings.json. A list replaces the configured one as a whole; a key the user has not
/// chosen keeps the configured value. Values are applied as given: the consumers already
/// refuse invalid ones (PathPolicy: no path; CustomCoreSpec: core not used), so a bad
/// value can never widen what is permitted.
/// </summary>
public sealed class UserSettingsOverlay(Func<UserSettingsSnapshot> snapshot) : IPostConfigureOptions<ProtectionOptions>
{
    public UserSettingsOverlay() : this(UserSettings.Current)
    {
    }

    public void PostConfigure(string? name, ProtectionOptions options) => Apply(options, snapshot());

    public static void Apply(ProtectionOptions options, UserSettingsSnapshot user)
    {
        if (user.RuleCheck is { } ruleCheck) options.Path.RuleCheck = ruleCheck;
        if (user.Require is { } require) options.Path.Require = require;
        if (user.Clients is { } clients) options.Path.Clients = [.. clients];
        if (user.BlockInbound is { } inbound) options.BlockInbound = inbound;
        if (user.CustomCore is { } core) options.Path.CustomCore = core;
        if (user.LocalNetworks is { } local) options.Path.LocalNetworks = [.. local];
        if (user.TunNetworks is { } tun) options.Path.TunNetworks = [.. tun];
        if (user.HeartbeatMinutes is { } heartbeat) options.HeartbeatMinutes = heartbeat;
    }
}

/// <summary>
/// Tells IOptionsMonitor&lt;ProtectionOptions&gt; to recompute when user-settings.json changes.
/// No file watcher: <see cref="UserSettings.CheckForChange"/> (one stat call) runs on every
/// control request and watchdog tick, and right after the service or CLI writes the file.
/// </summary>
public sealed class UserSettingsChangeTokenSource : IOptionsChangeTokenSource<ProtectionOptions>, IDisposable
{
    private readonly Lock _gate = new();
    private CancellationTokenSource _cts = new();

    public UserSettingsChangeTokenSource() => UserSettings.Changed += Fire;

    public string? Name => Microsoft.Extensions.Options.Options.DefaultName;

    public IChangeToken GetChangeToken()
    {
        lock (_gate)
        {
            return new CancellationChangeToken(_cts.Token);
        }
    }

    private void Fire()
    {
        CancellationTokenSource old;
        lock (_gate)
        {
            old = _cts;
            _cts = new CancellationTokenSource();
        }

        old.Cancel();
        old.Dispose();
    }

    public void Dispose()
    {
        UserSettings.Changed -= Fire;
        _cts.Dispose();
    }
}
