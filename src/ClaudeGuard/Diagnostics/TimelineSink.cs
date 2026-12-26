using System.Text.Json.Nodes;
using Serilog.Core;
using Serilog.Events;

namespace ClaudeGuard.Diagnostics;

/// <summary>
/// Copies the service's warnings and errors into the first-use timeline (D-062), so every
/// problem the service noticed sits next to the decisions and incidents around it. The same
/// message within 60 s is folded (counted, not repeated). Redacted like every timeline string.
/// </summary>
public sealed class TimelineSink : ILogEventSink
{
    private static readonly TimeSpan Fold = TimeSpan.FromSeconds(60);
    private readonly Lock _gate = new();
    private readonly Dictionary<string, (DateTime Last, int Folded)> _recent = new(StringComparer.Ordinal);

    public void Emit(LogEvent logEvent)
    {
        if (logEvent.Level < LogEventLevel.Warning)
        {
            return;
        }

        var message = logEvent.RenderMessage();
        if (message.Length > 600)
        {
            message = message[..600] + "…";
        }

        int folded;
        lock (_gate)
        {
            var now = logEvent.Timestamp.UtcDateTime;
            if (_recent.TryGetValue(message, out var r) && now - r.Last < Fold)
            {
                _recent[message] = (r.Last, r.Folded + 1);
                return;
            }

            folded = r.Folded;
            _recent[message] = (now, 0);
            if (_recent.Count > 200)
            {
                foreach (var old in _recent.Where(kv => now - kv.Value.Last > Fold).Select(kv => kv.Key).ToList())
                {
                    _recent.Remove(old);
                }
            }
        }

        var source = logEvent.Properties.TryGetValue("SourceContext", out var ctx) ? ctx.ToString().Trim('"').Split('.')[^1] : null;
        Timeline.Write("log", new JsonObject
        {
            ["level"] = logEvent.Level.ToString(),
            ["source"] = source,
            ["message"] = Protection.ProtectionWorker.ControlAuditForTimeline(message),
            ["exception"] = logEvent.Exception is { } ex ? $"{ex.GetType().Name}: {ex.Message}" : null,
            ["foldedBefore"] = folded > 0 ? folded : null,
        });
    }
}
