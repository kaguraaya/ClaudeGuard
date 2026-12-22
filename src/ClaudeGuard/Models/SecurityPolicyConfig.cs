namespace ClaudeGuard.Models;

public sealed class SecurityPolicyConfig
{
    public string ActiveProfile { get; set; } = "Default";

    public List<SecurityProfile> Profiles { get; set; } = new()
    {
        SecurityProfile.CreateDefault(),
        SecurityProfile.CreateCompanyVpn(),
        SecurityProfile.CreatePersonalVpn()
    };

    public SecurityProfile GetActiveProfile()
    {
        return Profiles.FirstOrDefault(p => string.Equals(p.Name, ActiveProfile, StringComparison.OrdinalIgnoreCase))
            ?? Profiles.FirstOrDefault()
            ?? SecurityProfile.CreateDefault();
    }
}
