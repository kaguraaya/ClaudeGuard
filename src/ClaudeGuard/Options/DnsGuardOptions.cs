namespace ClaudeGuard.Options;

public sealed class DnsGuardOptions
{
    public const string SectionName = "Dns";

    public List<string> KillSwitchDns { get; set; } = new() { "127.0.0.1" };

    public string BackupFilePath { get; set; } = "%ProgramData%\\ClaudeGuard\\dns-backup.json";
}
