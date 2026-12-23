using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using ClaudeGuard.Adapters;
using ClaudeGuard.Wfp;
using ClaudeGuard.Wfp.Loopback;
using Microsoft.Win32;

namespace ClaudeGuard.HostSafe;

/// <summary>
/// Host-Safe diagnostics (`ClaudeGuard.exe --diagnose`): a read-only report of the facts
/// ClaudeGuard bases decisions on, safe to run on an everyday computer.
///
/// Guarantees (checked by scripts/ci/host-safe.ps1 on every CI run):
///  - changes nothing: no WFP object, DNS, route, proxy, firewall, audit, ETW or pktmon
///    setting is written; the DNS cache is not flushed; no log file or event source is
///    created (this mode runs before the service's logger is set up);
///  - sends no network traffic (route lookups query the local routing table only);
///  - starts, stops or signals no process; never runs or updates Claude;
///  - reads no credentials, account data, chats, subscriptions or full proxy
///    configuration; IP addresses appear only as their class;
///  - runs without elevation; what needs Administrator is reported as unknown.
/// The only write is the report file named with --out.
/// </summary>
public static class HostSafeDiagnostics
{
    public const int SchemaVersion = 1;

    private static readonly string[] TunHints = ["wintun", "tun", "mihomo", "meta", "clash", "sing", "xray", "v2ray", "wireguard", "tap"];
    private static readonly string[] ClaudeProcessNames = ["claude", "Claude"];

    public static int Run(string[] args)
    {
        var report = Collect();
        var json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
        var outIndex = Array.FindIndex(args, a => a.Equals("--out", StringComparison.OrdinalIgnoreCase));
        if (outIndex >= 0 && outIndex + 1 < args.Length)
        {
            File.WriteAllText(args[outIndex + 1], json);
            Console.WriteLine($"Report written to {args[outIndex + 1]} (review it before sharing).");
        }
        else
        {
            Console.WriteLine(json);
        }

        return 0;
    }

    public static Dictionary<string, object?> Collect()
    {
        var unknown = new List<string>();
        var elevated = IsElevated();
        var r = new Dictionary<string, object?>
        {
            ["schema"] = SchemaVersion,
            ["mode"] = "host-safe (read-only)",
            ["toolVersion"] = typeof(HostSafeDiagnostics).Assembly.GetName().Version?.ToString(),
            ["utc"] = DateTime.UtcNow.ToString("O"),
            ["os"] = Environment.OSVersion.VersionString,
            ["elevated"] = elevated,
        };

        r["adapters"] = Guard(unknown, "adapters", Adapters);
        r["defaultRoute"] = Guard(unknown, "defaultRoute", () => DefaultRoute(unknown));
        r["nrptRules"] = Guard(unknown, "nrptRules", () => NrptRuleCount());
        r["proxyClients"] = Guard(unknown, "proxyClients", () => ProxyObserver.ObserveAll(SystemSnapshot.Take()));
        r["claude"] = Guard(unknown, "claude", () => ClaudeFacts(unknown));
        r["claudeGuard"] = Guard(unknown, "claudeGuard", () => ClaudeGuardFacts(elevated, unknown));
        r["unknown"] = unknown;
        return r;
    }

    // --- Pieces ----------------------------------------------------------------------

    private static List<Dictionary<string, object?>> Adapters()
    {
        var list = new List<Dictionary<string, object?>>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
            {
                continue;
            }

            var p = ni.GetIPProperties();
            var a = new Dictionary<string, object?>
            {
                ["alias"] = ni.Name,
                ["type"] = ni.NetworkInterfaceType.ToString(),
                ["status"] = ni.OperationalStatus.ToString(),
                ["looksLikeTun"] = TunHints.Any(h => (ni.Name + " " + ni.Description).Contains(h, StringComparison.OrdinalIgnoreCase)),
                ["addressClasses"] = p.UnicastAddresses.Select(u => AddressClass.Of(u.Address)).Distinct().OrderBy(x => x).ToList(),
                ["gatewayClasses"] = p.GatewayAddresses.Select(g => AddressClass.Of(g.Address)).Distinct().OrderBy(x => x).ToList(),
                ["dnsServerClasses"] = p.DnsAddresses.Select(AddressClass.Of).Distinct().OrderBy(x => x).ToList(),
            };
            try
            {
                var v4 = p.GetIPv4Properties();
                a["ifIndex"] = v4.Index;
                a["ipv4Forwarding"] = v4.IsForwardingEnabled;
            }
            catch (NetworkInformationException)
            {
                a["ipv4"] = "not bound";
            }

            list.Add(a);
        }

        return list;
    }

    private static Dictionary<string, object?> DefaultRoute(List<string> unknown)
    {
        // GetBestInterfaceEx consults the local routing table; nothing is sent.
        var result = new Dictionary<string, object?>();
        foreach (var (family, probe) in new[] { ("ipv4", IPAddress.Parse("192.0.2.1")), ("ipv6", IPAddress.Parse("2001:db8::1")) })
        {
            var sa = SockAddr(probe);
            var rc = GetBestInterfaceEx(sa, out var index);
            if (rc != 0)
            {
                result[family] = null;
                unknown.Add($"defaultRoute.{family}: no route (error {rc})");
                continue;
            }

            var ni = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n =>
            {
                try { return probe.AddressFamily == AddressFamily.InterNetwork ? n.GetIPProperties().GetIPv4Properties().Index == index : n.GetIPProperties().GetIPv6Properties().Index == index; }
                catch (NetworkInformationException) { return false; }
            });
            result[family] = new Dictionary<string, object?> { ["ifIndex"] = index, ["alias"] = ni?.Name };
        }

        return result;
    }

    private static int NrptRuleCount()
    {
        // Local and Group Policy NRPT rules; registry keys are opened read-only.
        var count = 0;
        foreach (var path in new[]
                 {
                     @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
                     @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
                 })
        {
            using var key = Registry.LocalMachine.OpenSubKey(path, writable: false);
            count += key?.SubKeyCount ?? 0;
        }

        return count;
    }

    private static Dictionary<string, object?> ClaudeFacts(List<string> unknown)
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var candidates = new Dictionary<string, string>
        {
            ["desktopSquirrel"] = Path.Combine(local, "AnthropicClaude", "claude.exe"),
            ["cliNative"] = Path.Combine(home, ".local", "bin", "claude.exe"),
            ["cliNpm"] = Path.Combine(appData, "npm", "claude.cmd"),
        };

        // Presence and file version only (PE version resource); nothing is executed and
        // no account or data directory is opened.
        var installs = candidates.ToDictionary(
            kv => kv.Key,
            kv => File.Exists(kv.Value)
                ? (object?)new Dictionary<string, object?> { ["present"] = true, ["fileVersion"] = SafeVersion(kv.Value) }
                : new Dictionary<string, object?> { ["present"] = false });
        unknown.Add("claude.msix: packaged (MSIX) installs are not checked");

        var pids = new HashSet<int>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (ClaudeProcessNames.Contains(p.ProcessName))
                {
                    pids.Add(p.Id);
                }
            }
        }

        var listeners = ListenerTable.Read()
            .Where(l => pids.Contains(l.Pid))
            .Select(l => new Dictionary<string, object?> { ["protocol"] = "tcp", ["addressClass"] = AddressClass.Of(l.Address), ["port"] = l.Port, ["acceptsNonLoopback"] = !IPAddress.IsLoopback(l.Address) })
            .ToList();
        unknown.Add("claude.listeners: TCP only; UDP endpoints are not listed");

        return new Dictionary<string, object?> { ["installs"] = installs, ["runningProcesses"] = pids.Count, ["tcpListeners"] = listeners };
    }

    private static Dictionary<string, object?> ClaudeGuardFacts(bool elevated, List<string> unknown)
    {
        var dir = AppContext.BaseDirectory;
        var r = new Dictionary<string, object?>();
        var apps = ProtectedAppsFromConfig(Path.Combine(dir, "appsettings.json"));
        r["protectedAppsConfigured"] = apps.Count;
        r["protectedAppsPresent"] = apps.Count(File.Exists);

        if (!elevated)
        {
            unknown.Add("claudeGuard.wfp: needs Administrator to query (nothing is changed either way)");
            return r;
        }

        try
        {
            // Opening a session and enumerating our own objects is read-only.
            using var enforcement = WfpEnforcement.Open(WfpPolicyKeys.Production);
            var state = enforcement.QueryState(apps.Select(AppEgressPolicy.NormalizePath).Distinct(StringComparer.Ordinal).ToList());
            r["wfp"] = new Dictionary<string, object?>
            {
                ["baseObjectsPresent"] = state.BaseObjectsPresent,
                ["allAppsBlocked"] = state.AllAppsBlocked,
                ["permits"] = state.OwnPermits.Count,
                ["unexpectedFilters"] = state.UnexpectedFilters.Count,
            };
        }
        catch (WfpException ex)
        {
            unknown.Add($"claudeGuard.wfp: query failed (0x{ex.ErrorCode:X8})");
        }

        return r;
    }

    // --- Helpers -----------------------------------------------------------------------

    private static object? Guard(List<string> unknown, string what, Func<object?> f)
    {
        try
        {
            return f();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException or NetworkInformationException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            unknown.Add($"{what}: {ex.GetType().Name}");
            return null;
        }
    }

    public static IReadOnlyList<string> ProtectedAppsFromConfig(string path)
    {
        if (!File.Exists(path))
        {
            return [];
        }

        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllBytes(path), new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            if (doc.RootElement.TryGetProperty("Protection", out var protection)
                && protection.TryGetProperty("ProtectedApps", out var apps)
                && apps.ValueKind == JsonValueKind.Array)
            {
                return apps.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!).ToList();
            }
        }
        catch (JsonException)
        {
        }

        return [];
    }

    private static string? SafeVersion(string path)
    {
        try { return FileVersionInfo.GetVersionInfo(path).ProductVersion; }
        catch (FileNotFoundException) { return null; }
    }

    private static bool IsElevated()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static byte[] SockAddr(IPAddress a)
    {
        var ep = new IPEndPoint(a, 0).Serialize();
        var bytes = new byte[ep.Size];
        for (var i = 0; i < ep.Size; i++)
        {
            bytes[i] = ep[i];
        }

        return bytes;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int GetBestInterfaceEx(byte[] pDestAddr, out uint pdwBestIfIndex);
}

/// <summary>Reduces an IP address to a coarse class; reports never contain addresses.</summary>
public static class AddressClass
{
    public static string Of(IPAddress a)
    {
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (IPAddress.IsLoopback(a)) return "loopback";
        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = a.GetAddressBytes();
            if (b[0] == 0) return "any-v4";
            if (b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168)) return "private-v4";
            if (b[0] == 198 && b[1] is 18 or 19) return "fakeip-v4(198.18/15)";
            if (b[0] == 169 && b[1] == 254) return "linklocal-v4";
            if (b[0] == 100 && b[1] is >= 64 and <= 127) return "cgnat-v4";
            return "public-v4";
        }

        if (a.Equals(IPAddress.IPv6Any)) return "any-v6";
        if (a.IsIPv6LinkLocal) return "linklocal-v6";
        if ((a.GetAddressBytes()[0] & 0xFE) == 0xFC) return "ula-v6";
        if (a.IsIPv6SiteLocal) return "sitelocal-v6";
        return "public-v6";
    }
}
