namespace ClaudeGuard.Services;

public sealed record PanicResetResult(bool Success, IReadOnlyList<string> Steps);

public interface IPanicResetService
{
    /// <summary>
    /// Restores every system change ClaudeGuard could have made: DNS, IPv6,
    /// firewall rules and profile defaults, deletes stale runtime state, flushes the
    /// DNS cache, and restarts the Windows DNS Client service (a safe, non-disruptive
    /// "restart networking" step - actual network adapters are never disabled/
    /// re-enabled, since that risks cutting off connectivity entirely, the opposite of
    /// what an emergency recovery tool should ever risk doing).
    ///
    /// Safe to call repeatedly - every underlying restore is itself a no-op when
    /// nothing was locked down, and this does not require the Windows Service to be
    /// running (this is exactly what backs `ClaudeGuard.exe --panic-reset`,
    /// which must work even when the service is stopped).
    /// </summary>
    Task<PanicResetResult> RunAsync(CancellationToken cancellationToken);
}
