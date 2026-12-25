using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace ClaudeGuard.Apps;

/// <summary>An executable's verified Authenticode signer, or why it has none.</summary>
public sealed record SignerInfo(bool Valid, string? Subject, string? Problem)
{
    /// <summary>The certificate's common name, e.g. "Anthropic, PBC".</summary>
    public string? CommonName => Subject is null ? null : X500Field(Subject, "CN");

    private static string? X500Field(string dn, string key)
    {
        // X500DistinguishedName.Format quotes values containing commas: CN="Anthropic, PBC", O=...
        var name = new X500DistinguishedName(dn);
        foreach (var rdn in name.EnumerateRelativeDistinguishedNames())
        {
            if (string.Equals(rdn.GetSingleElementType().FriendlyName, key, StringComparison.OrdinalIgnoreCase)
                || (key == "CN" && rdn.GetSingleElementType().Value == "2.5.4.3"))
            {
                return rdn.GetSingleElementValue();
            }
        }

        return null;
    }
}

/// <summary>
/// Verifies an embedded Authenticode signature (WinVerifyTrust: file integrity and chain to
/// a trusted root; revocation is not checked so verification works offline and sends
/// nothing) and reads the signer certificate. Results are cached per file identity (path,
/// size, last write time): hashing a 200 MB binary is done once, not on every scan.
/// </summary>
public static class AuthenticodeSigner
{
    private static readonly ConcurrentDictionary<(string Path, long Length, DateTime Write), SignerInfo> Cache = new(StringTupleComparer.Instance);

    public static SignerInfo Verify(string path)
    {
        FileInfo info;
        try
        {
            info = new FileInfo(path);
            if (!info.Exists)
            {
                return new SignerInfo(false, null, "file not found");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return new SignerInfo(false, null, ex.GetType().Name);
        }

        var key = (info.FullName, info.Length, info.LastWriteTimeUtc);
        if (Cache.TryGetValue(key, out var cached))
        {
            return cached;
        }

        var result = VerifyUncached(info.FullName);
        if (Cache.Count > 512)
        {
            Cache.Clear();
        }

        Cache[key] = result;
        return result;
    }

    private static SignerInfo VerifyUncached(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new SignerInfo(false, null, "Authenticode needs Windows");
        }

        var status = WinVerifyTrustFile(path);
        if (status != 0)
        {
            return new SignerInfo(false, null, $"not validly signed (0x{status:X8})");
        }

        try
        {
#pragma warning disable SYSLIB0057 // the signer of a signed file; the file was verified above
            using var cert = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            return new SignerInfo(true, cert.Subject, null);
        }
        catch (System.Security.Cryptography.CryptographicException ex)
        {
            return new SignerInfo(false, null, $"signer unreadable ({ex.HResult:X8})");
        }
    }

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private static int WinVerifyTrustFile(string path)
    {
        var file = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = path };
        var filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(file, filePtr, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = 2,              // WTD_UI_NONE
                fdwRevocationChecks = 0,     // WTD_REVOKE_NONE
                dwUnionChoice = 1,           // WTD_CHOICE_FILE
                pFile = filePtr,
                dwStateAction = 1,           // WTD_STATEACTION_VERIFY
                dwProvFlags = 0x10 | 0x1000, // WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL (no network)
            };
            var action = GenericVerifyV2;
            var result = WinVerifyTrust(-1, ref action, ref data);
            data.dwStateAction = 2; // WTD_STATEACTION_CLOSE
            WinVerifyTrust(-1, ref action, ref data);
            return result;
        }
        finally
        {
            Marshal.DestroyStructure<WINTRUST_FILE_INFO>(filePtr);
            Marshal.FreeHGlobal(filePtr);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszFilePath;
        public nint hFile;
        public nint pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public nint pPolicyCallbackData;
        public nint pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public nint pFile;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public nint pSignatureSettings;
    }

#pragma warning disable SYSLIB1054 // ref struct marshalling with a nested pointer; DllImport is clearer here
    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(nint hwnd, ref Guid action, ref WINTRUST_DATA data);
#pragma warning restore SYSLIB1054

    private sealed class StringTupleComparer : IEqualityComparer<(string Path, long Length, DateTime Write)>
    {
        public static readonly StringTupleComparer Instance = new();

        public bool Equals((string Path, long Length, DateTime Write) x, (string Path, long Length, DateTime Write) y) =>
            string.Equals(x.Path, y.Path, StringComparison.OrdinalIgnoreCase) && x.Length == y.Length && x.Write == y.Write;

        public int GetHashCode((string Path, long Length, DateTime Write) o) =>
            HashCode.Combine(StringComparer.OrdinalIgnoreCase.GetHashCode(o.Path), o.Length, o.Write);
    }
}
