namespace ClaudeGuard.Diagnostics;

/// <summary>
/// The step marks of docs/first-use.md (tray menu and <c>--observe mark</c>). Each label is
/// written into the timeline when the user starts that step, so the report can show what
/// ClaudeGuard decided, and which way Claude connected, right after it.
/// </summary>
public static class FirstUseSteps
{
    public const string LookedWrong = "looked wrong just now";

    public static readonly IReadOnlyList<string> Observe =
    [
        "O1: TUN on - Claude Desktop in use",
        "O2: Claude Code in a terminal",
        "O3: switched proxy node",
        "O4: TUN off - system proxy only",
        "O5: proxy client in direct mode",
        "O6: quit the proxy client",
        "O7: started the proxy client again",
        "O8: sleep then wake",
        "O9: changed network (Wi-Fi or cable)",
        "O10: restarted Claude Desktop",
        "O11: restarted the computer",
        "O12: back to my usual setup",
    ];

    public static readonly IReadOnlyList<string> Protect =
    [
        "P1: protection on - usual setup",
        "P2: quit the proxy client",
        "P3: started the proxy client again",
        "P4: proxy client in direct mode",
        "P5: other programs checked",
    ];
}
