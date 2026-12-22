namespace ClaudeGuard.Models;

public sealed class AdapterDnsBackup
{
    /// <summary>Stable GUID (NetworkInterface.Id) - the primary matching key.</summary>
    public string InterfaceId { get; set; } = string.Empty;

    /// <summary>Friendly name/alias at backup time - falls back to this if the GUID lookup fails (e.g. after certain driver reinstalls).</summary>
    public string InterfaceName { get; set; } = string.Empty;

    /// <summary>IPv4 interface index at backup time - a third, independent fallback matching key alongside GUID and alias.</summary>
    public int InterfaceIndex { get; set; } = -1;

    public bool WasDhcp { get; set; }

    public List<string> DnsServers { get; set; } = new();
}

public sealed class DnsBackupState
{
    public bool LockedDown { get; set; }

    public List<AdapterDnsBackup> Adapters { get; set; } = new();
}
