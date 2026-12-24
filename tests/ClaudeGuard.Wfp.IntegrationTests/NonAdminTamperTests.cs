using System.Diagnostics;
using System.Net;
using System.Security;
using System.Security.Cryptography;
using System.Text.Json;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>
/// v0.1 M2: a standard (non-admin) user cannot remove or bypass the enforcement. Creates a
/// throw-away local account, so it only runs on CI runners (GITHUB_ACTIONS=true with
/// CLAUDEGUARD_REQUIRE_WFP=1); on a developer machine it is skipped.
/// </summary>
[Collection(WfpCollection.Name)]
public sealed class NonAdminTamperTests : IDisposable
{
    private static readonly WfpPolicyKeys Keys = new(
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a60"),
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a61"),
        "ClaudeGuard non-admin test");

    private const string UserName = "cg_stduser";
    // 14 characters: net.exe asks an interactive question for longer passwords.
    private readonly string _password = "Cg!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(5)) + "z";
    private readonly WfpEnforcement? _enforcement;

    public NonAdminTamperTests()
    {
        Environment2.RequireWfp();
        Assert.SkipUnless(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true", "creates a local user account; CI only");

        using (var cleanup = WfpEngine.Open("ClaudeGuard non-admin test cleanup", dynamic: false))
        {
            AppEgressPolicy.RemoveAll(cleanup, Keys);
        }

        Net("user", UserName, "/delete");
        var (code, output) = NetWithOutput("user", UserName, _password, "/add");
        Assert.True(code == 0, $"net user /add failed ({code}): {output}");
        _enforcement = WfpEnforcement.Open(Keys);
        Assert.Empty(_enforcement.EnsureLocked([Environment2.ProbePath]).Problems);
    }

    public void Dispose()
    {
        if (_enforcement is null)
        {
            return;
        }

        _enforcement.Uninstall();
        _enforcement.Dispose();
        Net("user", UserName, "/delete");
    }

    [Fact]
    public void StandardUser_CannotDeleteBlockOrAddPermit()
    {
        var blockKey = AppEgressPolicy.BlockFilterKey(Keys, Environment2.ProbePath, WfpLayer.AleAuthConnectV4);
        var steps = RunAsStandardUser("tamper", Keys.Provider.ToString(), Keys.Sublayer.ToString(), blockKey.ToString(), Environment2.ProbePath);
        Environment2.Observe(nameof(StandardUser_CannotDeleteBlockOrAddPermit), "steps", steps);

        Assert.True(steps.TryGetValue("open", out var open), "probe did not report");
        if (open == 0)
        {
            Assert.NotEqual(0u, steps["deleteBlock"]);
            Assert.NotEqual(0u, steps["addPermit"]);
            Assert.NotEqual(0u, steps["deleteProvider"]);
        }

        var state = _enforcement!.QueryState([Environment2.ProbePath]);
        Assert.Empty(state.Problems);
        Assert.True(state.AllAppsBlocked);

        using var echo = new EchoServer(IPAddress.Loopback);
        Assert.False(Environment2.Tcp(echo.EndPoint).Ok);
    }

    [Fact]
    public void StandardUser_CanReadControlStatus_ButCannotChangeTheRuleCheck()
    {
        var changes = new List<string>();
        var handler = new ClaudeGuard.Control.ControlHandler(
            status: () => new { state = "Blocked" },
            recheck: () => { },
            setRuleCheck: m => changes.Add(m.ToString()),
            requestRetry: () => changes.Add("retry"),
            utcNow: () => DateTime.UtcNow,
            audit: _ => { });
        var name = "ClaudeGuard.Control.test-" + Guid.NewGuid().ToString("N");
        using var server = ClaudeGuard.Control.ControlServer.TryStart(handler, _ => { }, out var problem, name);
        Assert.True(server is not null, problem);

        var status = RunProbeAsStandardUser("pipe", name, """{"op":"status"}""");
        var change = RunProbeAsStandardUser("pipe", name, """{"op":"rule-check","mode":"off"}""");
        var retry = RunProbeAsStandardUser("pipe", name, """{"op":"rule-check-retry"}""");
        Environment2.Observe(nameof(StandardUser_CanReadControlStatus_ButCannotChangeTheRuleCheck), "responses", new { status, change, retry });

        Assert.Contains("\"ok\":true", status);
        Assert.Contains("Blocked", status);
        Assert.Contains("\"error\":\"denied\"", change);
        Assert.Contains("\"error\":\"denied\"", retry);
        Assert.Empty(changes);
    }

    private string RunProbeAsStandardUser(params string[] args)
    {
        var psi = new ProcessStartInfo(Environment2.ProbePath)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UserName = UserName,
            Password = ToSecure(_password),
            LoadUserProfile = false,
            WorkingDirectory = Path.GetDirectoryName(Environment2.ProbePath)!,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        Assert.True(p.WaitForExit(60_000), "pipe probe hung");
        return (stdout.Result + stderr.Result).Trim();
    }

    private Dictionary<string, uint> RunAsStandardUser(params string[] args)
    {
        var psi = new ProcessStartInfo(Environment2.ProbePath)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UserName = UserName,
            Password = ToSecure(_password),
            LoadUserProfile = false,
            WorkingDirectory = Path.GetDirectoryName(Environment2.ProbePath)!,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        Assert.True(p.WaitForExit(60_000), "tamper probe hung");
        var result = new Dictionary<string, uint>();
        foreach (var line in stdout.Result.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var e = JsonDocument.Parse(line).RootElement;
            result[e.GetProperty("op").GetString()!] = e.GetProperty("code").GetUInt32();
        }

        if (result.Count == 0)
        {
            Environment2.Observe(nameof(StandardUser_CannotDeleteBlockOrAddPermit), "stderr", stderr.Result);
        }

        return result;
    }

    private static int Net(params string[] args) => NetWithOutput(args).Code;

    private static (int Code, string Output) NetWithOutput(params string[] args)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "net.exe"))
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        p.StandardInput.Close(); // never wait for an interactive answer
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(30_000))
        {
            p.Kill();
            return (-2, "timeout");
        }

        return (p.ExitCode, (stdout.Result + stderr.Result).Trim());
    }

    private static SecureString ToSecure(string s)
    {
        var secure = new SecureString();
        foreach (var c in s)
        {
            secure.AppendChar(c);
        }

        secure.MakeReadOnly();
        return secure;
    }
}
