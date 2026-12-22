namespace ClaudeGuard.Models;

public sealed record DiagnosticCheck(string Name, bool Passed, string Detail);

public sealed class DiagnosticsReport
{
    public bool OverallPassed { get; set; }

    public List<DiagnosticCheck> Checks { get; set; } = new();
}
