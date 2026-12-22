namespace ClaudeGuard.Models;

public sealed class AdapterIPv6Backup
{
    /// <summary>Stable GUID (NetworkInterface.Id) - the primary matching key.</summary>
    public string InterfaceId { get; set; } = string.Empty;

    /// <summary>Friendly name/alias at backup time - falls back to this if the GUID lookup fails.</summary>
    public string InterfaceName { get; set; } = string.Empty;

    /// <summary>Interface index at backup time - a third, independent fallback matching key alongside GUID and alias.</summary>
    public int InterfaceIndex { get; set; } = -1;

    public bool WasEnabled { get; set; }
}

public sealed class IPv6BackupState
{
    public bool Disabled { get; set; }

    public List<AdapterIPv6Backup> Adapters { get; set; } = new();
}
