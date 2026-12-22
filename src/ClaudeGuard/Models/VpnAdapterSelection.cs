namespace ClaudeGuard.Models;

/// <summary>
/// A structured, multi-identifier reference to a specific network adapter, set via the
/// Tray app's adapter selector UI and persisted to `vpn-adapter.json`. Never relies on
/// FriendlyName alone - Windows renames adapters (Ethernet 2 -> Ethernet 3, etc.), so
/// resolution falls back through GUID -> MAC address -> InterfaceDescription ->
/// InterfaceIndex -> LastKnownAlias, in that order, every time the adapter needs to be
/// found again. Any one surviving identifier is enough.
/// </summary>
public sealed class VpnAdapterSelection
{
    /// <summary>NetworkInterface.Id - a GUID, the most stable identifier across renames.</summary>
    public string? Guid { get; set; }

    public int InterfaceIndex { get; set; } = -1;

    /// <summary>InterfaceDescription (driver-level name) at selection time.</summary>
    public string? Description { get; set; }

    /// <summary>InterfaceAlias (friendly name) at selection time - NOT the sole identifier.</summary>
    public string? FriendlyName { get; set; }

    public string? MacAddress { get; set; }

    /// <summary>The most recently observed alias - kept up to date on every successful re-resolution, purely for display/diagnostics.</summary>
    public string? LastKnownAlias { get; set; }

    public bool IsEmpty => Guid is null && MacAddress is null && Description is null && InterfaceIndex < 0;
}
