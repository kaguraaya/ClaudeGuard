namespace ClaudeGuard.Services;

public sealed record SelfTestResult(bool Passed, IReadOnlyList<string> Findings);

public interface IStartupSelfTestService
{
    /// <summary>
    /// Verifies firewall COM access, the DNS/state backup directory is writable, Event
    /// Log access, and basic configuration sanity. Never throws - failures are
    /// reported in the result. A failed self-test does not stop the service from
    /// starting (it already starts fail-closed by default), but is logged loudly
    /// (Warning/Error) so an administrator notices a subsystem is not working.
    /// </summary>
    Task<SelfTestResult> RunAsync(CancellationToken cancellationToken);
}
