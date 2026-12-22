using System.Text.RegularExpressions;

namespace ClaudeGuard.Interop;

/// <summary>
/// Matches an adapter's InterfaceDescription / InterfaceAlias (NetworkInterface.Description
/// / NetworkInterface.Name in .NET) against configured patterns. Every pattern is tried as a
/// case-insensitive regex first (a plain word like "Fortinet" is already a valid regex that
/// behaves exactly like a substring search), and falls back to a literal, case-insensitive
/// substring match if the pattern is not valid regex syntax - so existing plain-text
/// configuration keeps working unchanged, and users who want tighter matching (e.g.
/// "^Fortinet SSL VPN.*Adapter( #\d+)?$") can opt into it without any config-shape change.
/// </summary>
internal static class AdapterPatternMatcher
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    public static bool IsMatch(string input, IEnumerable<string> patterns)
    {
        if (string.IsNullOrEmpty(input))
        {
            return false;
        }

        foreach (var pattern in patterns)
        {
            if (string.IsNullOrWhiteSpace(pattern))
            {
                continue;
            }

            if (MatchesPattern(input, pattern))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesPattern(string input, string pattern)
    {
        try
        {
            return Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout);
        }
        catch (ArgumentException)
        {
            // Not valid regex syntax (e.g. an unescaped '(' from a friendly name) - treat the
            // pattern as a literal substring instead of rejecting the whole configuration.
            return input.Contains(pattern, StringComparison.OrdinalIgnoreCase);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }
}
