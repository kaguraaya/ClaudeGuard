using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace ClaudeGuard.Diagnostics;

/// <summary>Version facts for the timeline and the feedback report: Windows build, .NET, Claude executables (file name and version only).</summary>
public static class EnvironmentInfo
{
    public static JsonObject Windows()
    {
        var o = new JsonObject { ["version"] = Environment.OSVersion.Version.ToString(), ["dotnet"] = RuntimeInformation.FrameworkDescription, ["cpus"] = Environment.ProcessorCount };
        if (!OperatingSystem.IsWindows())
        {
            return o;
        }

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            foreach (var name in new[] { "ProductName", "DisplayVersion", "EditionID", "InstallationType", "CurrentBuild", "UBR" })
            {
                if (key?.GetValue(name) is { } v)
                {
                    o[name] = v.ToString();
                }
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
        }

        return o;
    }

    /// <summary>File name, product version and whether it exists, for each executable (no paths).</summary>
    public static JsonArray Apps(IEnumerable<string> paths) => new([.. paths.Select(p =>
    {
        string? version = null;
        var exists = File.Exists(p);
        if (exists)
        {
            try
            {
                var info = FileVersionInfo.GetVersionInfo(p);
                version = info.ProductVersion ?? info.FileVersion;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
            }
        }

        return (JsonNode)new JsonObject { ["file"] = Path.GetFileName(p), ["version"] = version, ["exists"] = exists };
    })]);
}
