namespace ClaudeGuard.Options;

public sealed class VpnOptions
{
    public const string SectionName = "Vpn";

    public List<string> AdapterPatterns { get; set; } = new();

    /// <summary>
    /// Executable names (matched via process inspection, never hardcoded paths - so an
    /// update that moves the install path is picked up automatically) for the VPN
    /// client software itself. These are ALWAYS allowed to send outbound traffic, even
    /// while the interface lockdown is engaged - otherwise the VPN client could never
    /// reconnect once its own physical adapter got blocked, permanently deadlocking the
    /// kill switch. See FirewallGuardService for how this is enforced (profile default
    /// action + explicit allow, not a competing Allow rule against the Block rule -
    /// Windows Firewall's explicit Block rules always beat explicit Allow rules
    /// regardless of specificity, so a naive "add an allow rule too" does not work).
    /// </summary>
    public List<string> VpnClientExecutables { get; set; } = new();

    public List<string> ConnectivityTestHosts { get; set; } = new() { "1.1.1.1", "8.8.8.8" };

    public int ConnectivityTestPort { get; set; } = 443;

    public int ConnectivityTestTimeoutMs { get; set; } = 3000;

    public string DnsTestQueryName { get; set; } = "www.microsoft.com";

    public int DnsTestTimeoutMs { get; set; } = 3000;

    /// <summary>
    /// Country-lookup providers tried in order (each must return a JSON body containing
    /// one of "country_code" / "countryCode" / "country"). A provider timing out,
    /// erroring, or rate-limiting (429/403 skip straight to the next provider, no
    /// local retry) falls through to the next one; only if ALL fail do we fail closed.
    /// ipwho.is is listed first: it's HTTPS-only and has no published rate limit for
    /// reasonable use, unlike ipapi.co (free tier now frequently returns 403/429) and
    /// ip-api.com (HTTP-only on its free tier, which some networks block/filter -
    /// this combination was observed in practice to fail closed indefinitely even
    /// with a fully healthy VPN tunnel, because ALL configured providers failed).
    /// </summary>
    public List<string> GeoIpProviders { get; set; } = new()
    {
        "https://ipwho.is/",
        "https://ipapi.co/json/",
        "http://ip-api.com/json/?fields=status,countryCode,query"
    };

    public int GeoIpTimeoutMs { get; set; } = 4000;

    /// <summary>
    /// How long a successful public-IP/country result may be reused before a fresh
    /// lookup is required. Keeps the watchdog's 10s tick from hammering external
    /// GeoIP providers while still catching a genuine VPN exit-IP change reasonably fast.
    /// </summary>
    public int GeoIpCacheSeconds { get; set; } = 60;

    /// <summary>
    /// Plain "what is my IP" providers used only to cross-check the current public
    /// egress IP (no country data). Used for exit-IP-change detection / resilience;
    /// a failure here never fails the health check on its own.
    /// </summary>
    public List<string> PublicIpProviders { get; set; } = new()
    {
        "https://api.ipify.org?format=json",
        "https://ifconfig.me/ip",
        "https://www.cloudflare.com/cdn-cgi/trace"
    };

    public List<string> BlockedCountryCodes { get; set; } = new() { "IR" };

    public int ReevaluationDebounceMs { get; set; } = 1500;

    /// <summary>
    /// Safety-net re-check interval. Network change events cannot detect a VPN tunnel
    /// that silently dies without any adapter/address change, so a lightweight
    /// state-only watchdog re-runs the same health check on this interval. It never
    /// modifies DNS/firewall/IPv6 itself - it only triggers the normal transition
    /// logic, which is already a no-op when nothing has changed.
    /// </summary>
    public int WatchdogIntervalSeconds { get; set; } = 10;
}
