namespace ClaudeGuard.Options;

public sealed class FirewallOptions
{
    public const string SectionName = "Firewall";

    public string RuleNamePrefix { get; set; } = "ClaudeGuard_Block_All_NonVPN";
}
