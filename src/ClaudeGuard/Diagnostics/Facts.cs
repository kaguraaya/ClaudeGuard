using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using ClaudeGuard.Adapters;
using ClaudeGuard.Protection;

namespace ClaudeGuard.Diagnostics;

/// <summary>
/// The objective facts snapshot of the first-use timeline (D-062): what was observed, not what
/// was concluded. It covers the proxy clients and cores (versions, TUN and mode, controller
/// answers, what was and was not checked), the network interfaces, WFP enforcement, DNS
/// exposure, running Claude processes, the settings and the service's own footprint.
/// It is written when anything in it changes (footprint excepted) and at least every 30
/// minutes. Whitelisted fields only: no controller endpoint or secret, node, address or full path.
/// </summary>
public sealed class FactsRecorder
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(30);

    private string _lastKey = "";
    private DateTime _lastWrittenUtc;

    /// <summary>Writes the snapshot if it changed or <see cref="Interval"/> has passed. Returns whether it wrote.</summary>
    public bool Record(JsonObject facts, DateTime utc)
    {
        var key = facts.DeepClone().AsObject();
        key.Remove("footprint");
        var text = key.ToJsonString();
        if (text == _lastKey && utc - _lastWrittenUtc < Interval)
        {
            return false;
        }

        facts["changed"] = text != _lastKey;
        _lastKey = text;
        _lastWrittenUtc = utc;
        Timeline.Write("facts", facts);
        return true;
    }

    public static JsonObject Build(IReadOnlyList<ProxyObservation> proxies, ProtectionStatus? status, IReadOnlyCollection<string> apps, ProtectionOptions options)
    {
        var facts = new JsonObject
        {
            ["proxies"] = new JsonArray([.. proxies.Select(p => (JsonNode)Proxy(p))]),
            ["network"] = Network(),
            ["claudeProcesses"] = ClaudeProcesses(apps),
            ["settings"] = new JsonObject
            {
                ["require"] = options.Path.Require,
                ["clients"] = options.Path.Clients.Count == 0 ? "all" : string.Join(",", options.Path.Clients),
                ["ruleCheck"] = (UserSettings.RuleCheck(out _) ?? options.Path.RuleCheck).ToString(),
                ["loopback"] = options.Loopback.Mode.ToString(),
                ["blockInbound"] = options.BlockInbound,
                ["customCore"] = string.IsNullOrWhiteSpace(options.Path.CustomCore.Executable) ? "off" : "on",
                ["localNetworks"] = options.Path.LocalNetworks.Count,
            },
        };

        if (status is not null)
        {
            facts["state"] = status.State.ToString();
            facts["enforcement"] = status.Enforcement is not { } e ? null : new JsonObject
            {
                ["baseObjectsPresent"] = e.BaseObjectsPresent,
                ["allAppsBlocked"] = e.AllAppsBlocked,
                ["apps"] = new JsonArray([.. e.Apps.Select(a => (JsonNode)new JsonObject
                {
                    ["file"] = Path.GetFileName(a.ExecutablePath),
                    ["exists"] = a.FileExists,
                    ["ipv4Blocked"] = a.V4Blocked,
                    ["ipv6Blocked"] = a.V6Blocked,
                })]),
                ["permits"] = e.OwnPermits.Count,
                ["unexpectedFilters"] = e.UnexpectedFilters.Count,
                ["permitGeneration"] = e.PermitGeneration,
                ["problems"] = new JsonArray([.. e.Problems.Select(p => (JsonNode?)p)]),
            };
            facts["dns"] = status.Evidence.Dns is not { } d ? null : new JsonObject
            {
                ["verdict"] = d.Verdict,
                ["otherInterfacesWithDns"] = d.OtherInterfacesWithDns,
                ["coreBlocksDnsOutsideTun"] = d.CoreBlocksDnsOutsideTun,
            };
            facts["evidenceSource"] = status.Evidence.Source;
        }

        using var self = Process.GetCurrentProcess();
        facts["footprint"] = new JsonObject
        {
            ["privateMB"] = Math.Round(self.PrivateMemorySize64 / 1048576.0, 1),
            ["handles"] = self.HandleCount,
            ["threads"] = self.Threads.Count,
            ["cpuSeconds"] = Math.Round(self.TotalProcessorTime.TotalSeconds, 1),
        };
        return facts;
    }

    /// <summary>One proxy client as observed: whitelisted fields (no endpoint, secret, node or address).</summary>
    public static JsonObject Proxy(ProxyObservation p) => new()
    {
        ["client"] = p.DisplayName,
        ["clientVersion"] = p.ClientVersion,
        ["combination"] = p.Combination.ToString(),
        ["verdict"] = p.Verdict.ToString(),
        ["cores"] = new JsonArray([.. p.Cores.Select(c => (JsonNode)new JsonObject { ["name"] = c.Name, ["version"] = c.FileVersion })]),
        ["tunAdapterUp"] = p.TunAdapter?.Up,
        ["controller"] = p.Controller is not { } c ? null : new JsonObject
        {
            ["kind"] = c.Kind,
            ["version"] = c.Version,
            ["mode"] = c.Mode,
            ["tunEnabled"] = c.TunEnabled,
            ["tunStrictRoute"] = c.TunStrictRoute,
            ["globalSelection"] = c.GlobalSelection.ToString(),
            ["proxyPorts"] = c.ProxyPorts.Count,
            ["ruleCheck"] = c.Rules is null ? null : "present",
        },
        ["checked"] = p.Checked.ToString(),
        ["facts"] = new JsonArray([.. p.Facts.Select(f => (JsonNode?)f)]),
        ["unknowns"] = new JsonArray([.. p.Unknowns.Select(u => (JsonNode?)u)]),
    };

    /// <summary>Up interfaces (loopback excepted): type and adapter name, address families, gateway, DNS server count, default route.</summary>
    public static JsonArray Network()
    {
        var result = new JsonArray();
        int? defaultIndex = null;
        try
        {
            defaultIndex = Interop.IpHelper.GetDefaultRouteInterfaceIndex();
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
        }

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                var props = nic.GetIPProperties();
                int? v4 = null;
                try
                {
                    v4 = props.GetIPv4Properties()?.Index;
                }
                catch (NetworkInformationException)
                {
                }

                var addresses = props.UnicastAddresses.Select(u => u.Address).ToList();
                if (addresses.Count == 0)
                {
                    continue; // filter and switch layers of an adapter: no address, nothing routes over them
                }

                result.Add(new JsonObject
                {
                    ["label"] = $"{nic.NetworkInterfaceType} '{nic.Description}'",
                    ["ipv4"] = addresses.Any(a => a.AddressFamily == AddressFamily.InterNetwork),
                    ["ipv6Global"] = addresses.Any(a => a.AddressFamily == AddressFamily.InterNetworkV6 && !a.IsIPv6LinkLocal && !a.IsIPv6SiteLocal),
                    ["gateway"] = props.GatewayAddresses.Count > 0,
                    ["dnsServers"] = props.DnsAddresses.Count,
                    ["defaultRoute"] = v4 is { } i && i == defaultIndex,
                    ["mtu"] = SafeMtu(props),
                });
            }
        }
        catch (NetworkInformationException)
        {
        }

        return result;
    }

    private static int? SafeMtu(IPInterfaceProperties props)
    {
        try
        {
            return props.GetIPv4Properties()?.Mtu;
        }
        catch (NetworkInformationException)
        {
            return null;
        }
    }

    /// <summary>Running processes per protected executable name (file name and count only).</summary>
    public static JsonArray ClaudeProcesses(IReadOnlyCollection<string> apps)
    {
        var result = new JsonArray();
        foreach (var name in apps.Select(Path.GetFileNameWithoutExtension).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var processes = Process.GetProcessesByName(name);
            result.Add(new JsonObject { ["name"] = name, ["running"] = processes.Length });
            foreach (var p in processes)
            {
                p.Dispose();
            }
        }

        return result;
    }
}
