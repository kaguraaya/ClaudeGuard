namespace ClaudeGuard.Wfp.Loopback;

/// <summary>
/// The pure decision behind D-020: which local ports a protected app may connect to.
/// No I/O; every input is passed in, so it is unit-tested on any OS.
/// </summary>
public static class LoopbackPolicy
{
    /// <summary>
    /// Proxy cores, tunnels, reverse proxies and port forwarders: anything that can relay a
    /// local connection to the internet without going through the verified proxy path.
    /// Matched on the executable name, so a renamed binary is not recognised (documented
    /// limitation; Strict mode does not depend on names).
    /// </summary>
    public static readonly IReadOnlySet<string> KnownForwarders = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        // Proxy cores and their GUI sidecars
        "mihomo", "clash", "clash-meta", "clash-premium", "verge-mihomo", "verge-mihomo-alpha",
        "sing-box", "xray", "v2ray", "v2fly", "hysteria", "hysteria2", "tuic-client", "naive",
        "trojan", "trojan-go", "sslocal", "ss-local", "shadowsocks", "brook", "juicity-client",
        "mieru", "wireproxy", "tor", "obfs4proxy", "lyrebird", "snowflake-client",
        // Tunnels and forwarders
        "gost", "frpc", "frps", "chisel", "ngrok", "cloudflared", "ssh", "plink", "socat", "ncat",
        "nc", "wslrelay", "com.docker.backend", "vpnkit",
        // HTTP proxies, reverse proxies, debugging proxies
        "privoxy", "polipo", "3proxy", "squid", "nginx", "caddy", "haproxy", "envoy", "traefik",
        "mitmproxy", "mitmdump", "mitmweb", "fiddler", "charles",
    };

    /// <summary>General-purpose runtimes: what they listen for depends on the script.</summary>
    public static readonly IReadOnlySet<string> GenericRuntimes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "node", "python", "pythonw", "python3", "py", "java", "javaw", "deno", "bun", "ruby",
        "php", "php-cgi", "perl", "dotnet", "pwsh", "powershell",
    };

    public static ListenerClass Classify(ListenerInfo listener, LoopbackOptions options, IReadOnlySet<ushort> portProxyPorts)
    {
        if (portProxyPorts.Contains(listener.Port))
        {
            return ListenerClass.Forwarder; // netsh interface portproxy (iphlpsvc)
        }

        if (string.IsNullOrEmpty(listener.ImagePath))
        {
            return listener.Pid == 4 ? ListenerClass.Ordinary : ListenerClass.Unknown; // PID 4: http.sys
        }

        var name = Path.GetFileNameWithoutExtension(listener.ImagePath.Replace('\\', '/'));
        if (KnownForwarders.Contains(name) || options.ExtraForwarders.Contains(name, StringComparer.OrdinalIgnoreCase))
        {
            return ListenerClass.Forwarder;
        }

        return GenericRuntimes.Contains(name) ? ListenerClass.GenericRuntime : ListenerClass.Ordinary;
    }

    /// <summary>
    /// Decides every port that has at least one loopback-reachable listener, plus every
    /// user-allowed port. Ports not in the result stay blocked by the app's Block filter.
    /// </summary>
    /// <param name="excludedPorts">Ports handled elsewhere (the verified proxy port).</param>
    public static IReadOnlyList<PortDecision> Decide(
        IEnumerable<ListenerInfo> listeners,
        LoopbackOptions options,
        IReadOnlySet<ushort> excludedPorts,
        IReadOnlySet<ushort> portProxyPorts)
    {
        var allowedPrograms = new HashSet<string>(options.AllowedPrograms.Select(Normalize), StringComparer.OrdinalIgnoreCase);
        var byPort = listeners.Where(l => l.AcceptsLoopback && !excludedPorts.Contains(l.Port))
            .GroupBy(l => l.Port)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<ListenerInfo>)[.. g]);
        foreach (var port in options.AllowedPorts.Where(p => !excludedPorts.Contains(p) && !byPort.ContainsKey(p)))
        {
            byPort[port] = [];
        }

        var decisions = new List<PortDecision>(byPort.Count);
        foreach (var (port, owners) in byPort.OrderBy(kv => kv.Key))
        {
            decisions.Add(DecidePort(port, owners, options, allowedPrograms, portProxyPorts));
        }

        return decisions;
    }

    private static PortDecision DecidePort(
        ushort port,
        IReadOnlyList<ListenerInfo> owners,
        LoopbackOptions options,
        HashSet<string> allowedPrograms,
        IReadOnlySet<ushort> portProxyPorts)
    {
        if (options.AllowedPorts.Contains(port))
        {
            return new(port, PortVerdict.Permit, "port allowed by user", owners);
        }

        var userAllowed = owners.Count > 0 && owners.All(o => o.ImagePath is not null && allowedPrograms.Contains(Normalize(o.ImagePath)));
        if (userAllowed)
        {
            return new(port, PortVerdict.Permit, "program allowed by user", owners);
        }

        if (options.Mode == LoopbackMode.Strict)
        {
            return new(port, PortVerdict.Block, "strict mode: port and program not on the allow lists", owners);
        }

        if (owners.Select(o => o.Pid).Distinct().Count() > 1)
        {
            // Two processes share the port (e.g. one on 0.0.0.0, one on 127.0.0.1): which
            // one receives Claude's connection cannot be known from here.
            var allOrdinary = owners.All(o => Classify(o, options, portProxyPorts) == ListenerClass.Ordinary
                || (o.ImagePath is not null && allowedPrograms.Contains(Normalize(o.ImagePath))));
            if (!allOrdinary)
            {
                return new(port, PortVerdict.Block, "several programs listen on this port and not all are ordinary", owners);
            }
        }

        foreach (var owner in owners)
        {
            if (owner.ImagePath is not null && allowedPrograms.Contains(Normalize(owner.ImagePath)))
            {
                continue;
            }

            switch (Classify(owner, options, portProxyPorts))
            {
                case ListenerClass.Forwarder:
                    return new(port, PortVerdict.Block, $"listener is a proxy/forwarder: {Name(owner)}", owners);
                case ListenerClass.Unknown:
                    return new(port, PortVerdict.Block, $"listener could not be identified (PID {owner.Pid})", owners);
                case ListenerClass.GenericRuntime when options.GenericRuntimesNeedApproval:
                    return new(port, PortVerdict.Block, $"general-purpose runtime needs approval: {Name(owner)}", owners);
            }
        }

        var generic = owners.Where(o => Classify(o, options, portProxyPorts) == ListenerClass.GenericRuntime).Select(Name).ToList();
        return new(port, PortVerdict.Permit,
            generic.Count > 0 ? $"general-purpose runtime (allowed, flagged): {string.Join(", ", generic)}" : $"ordinary program: {string.Join(", ", owners.Select(Name).Distinct())}",
            owners);
    }

    private static string Name(ListenerInfo l) => l.ImagePath is null ? $"PID {l.Pid}" : Path.GetFileName(l.ImagePath.Replace('\\', '/'));

    private static string Normalize(string path) => path.Replace('/', '\\').TrimEnd('\\');
}
