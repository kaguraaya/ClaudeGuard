namespace ClaudeGuard.Options;

public sealed class IPv6Options
{
    public const string SectionName = "IPv6";

    public string StateFilePath { get; set; } = "%ProgramData%\\ClaudeGuard\\ipv6-backup.json";
}
