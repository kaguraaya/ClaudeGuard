using System.Diagnostics;
using System.Net.NetworkInformation;
using ClaudeGuard.Wfp.Loopback;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>
/// The cheap process and adapter readers used every verification must see what the
/// framework's (expensive) enumerations see.
/// </summary>
public class SystemTablesTests
{
    [Fact]
    public void FindProcesses_MatchesTheFrameworkByNameAndPid()
    {
        using var self = Process.GetCurrentProcess();
        var name = self.ProcessName;
        var found = SystemTables.FindProcesses(n => n.Equals(name, StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(found);
        Assert.Contains((self.Id, name), found!.Select(f => (f.Pid, f.Name)), new PidNameComparer());

        // Every process the framework lists under a sample of names is found too (names
        // without ".exe", case-insensitive), and nothing else is returned.
        var names = Process.GetProcesses().Select(p => { using (p) return p.ProcessName; }).Distinct(StringComparer.OrdinalIgnoreCase).Take(40).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var framework = Process.GetProcesses().Select(p => { using (p) return (p.Id, p.ProcessName); }).Where(p => names.Contains(p.ProcessName)).ToList();
        var ours = SystemTables.FindProcesses(n => names.Contains(n.ToString()))!;
        var stillRunning = framework.Where(p => { try { using var q = Process.GetProcessById(p.Id); return true; } catch (ArgumentException) { return false; } }).ToList();
        var missing = stillRunning.Where(p => !ours.Any(o => o.Pid == p.Id)).ToList();
        Assert.True(missing.Count <= 2, "missing: " + string.Join(", ", missing)); // processes may exit between the two reads
        Assert.All(ours, o => Assert.Contains(o.Name, names));
    }

    [Fact]
    public void ReadAdapters_MatchesNetworkInterface()
    {
        // The framework's view as the verifier used it before: every interface whose IPv4 or
        // IPv6 properties can be read (hidden ones included).
        var framework = new List<(string, bool, uint)>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                var props = ni.GetIPProperties();
                var index = (uint)(ni.Supports(NetworkInterfaceComponent.IPv4) ? props.GetIPv4Properties().Index : props.GetIPv6Properties().Index);
                framework.Add((ni.Name, ni.OperationalStatus == OperationalStatus.Up, index));
            }
            catch (NetworkInformationException)
            {
            }
        }

        var ours = SystemTables.ReadAdapters();
        Assert.NotNull(ours);
        Environment2.Observe(nameof(SystemTablesTests), "adapters", new { framework = framework.Count, ours = ours!.Count });
        Assert.Equal(framework.OrderBy(f => f.Item3).ThenBy(f => f.Item1), ours.OrderBy(o => o.IfIndex).ThenBy(o => o.Alias));
    }

    [Fact]
    public void ProcessImage_GivesTheWin32PathAndStartOfThisProcess()
    {
        using var self = Process.GetCurrentProcess();
        var (path, start) = ListenerTable.ProcessImage(self.Id);
        Assert.Equal(self.MainModule!.FileName, path, StringComparer.OrdinalIgnoreCase);
        Assert.NotNull(start);
        Assert.InRange((start!.Value - self.StartTime.ToUniversalTime()).Duration().TotalMilliseconds, 0, 1);
    }

    private sealed class PidNameComparer : IEqualityComparer<(int, string)>
    {
        public bool Equals((int, string) a, (int, string) b) => a.Item1 == b.Item1 && string.Equals(a.Item2, b.Item2, StringComparison.OrdinalIgnoreCase);
        public int GetHashCode((int, string) v) => v.Item1;
    }
}
