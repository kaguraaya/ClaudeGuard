namespace ClaudeGuard.Wfp;

/// <summary>A WFP API call failed. <see cref="ErrorCode"/> is the raw DWORD it returned.</summary>
public sealed class WfpException : Exception
{
    public WfpException(string operation, uint errorCode)
        : base($"{operation} failed with 0x{errorCode:X8} ({Describe(errorCode)})")
    {
        Operation = operation;
        ErrorCode = errorCode;
        HResult = unchecked((int)errorCode);
    }

    public string Operation { get; }

    public uint ErrorCode { get; }

    public bool IsAccessDenied => ErrorCode == Native.FwpErrors.AccessDenied;

    internal static void ThrowIfFailed(uint result, string operation)
    {
        if (result != Native.FwpErrors.Success)
        {
            throw new WfpException(operation, result);
        }
    }

    private static string Describe(uint code) => code switch
    {
        Native.FwpErrors.AccessDenied => "access denied; WFP management needs Administrator or LocalSystem",
        Native.FwpErrors.FilterNotFound => "FWP_E_FILTER_NOT_FOUND",
        Native.FwpErrors.ProviderNotFound => "FWP_E_PROVIDER_NOT_FOUND",
        Native.FwpErrors.SublayerNotFound => "FWP_E_SUBLAYER_NOT_FOUND",
        Native.FwpErrors.NotFound => "FWP_E_NOT_FOUND",
        Native.FwpErrors.AlreadyExists => "FWP_E_ALREADY_EXISTS",
        Native.FwpErrors.InUse => "FWP_E_IN_USE",
        0x8032000B => "FWP_E_DYNAMIC_SESSION_IN_PROGRESS",
        0x8032000C => "FWP_E_WRONG_SESSION",
        0x8032000D => "FWP_E_NO_TXN_IN_PROGRESS",
        0x8032000E => "FWP_E_TXN_IN_PROGRESS",
        0x8032000F => "FWP_E_TXN_ABORTED",
        0x80320010 => "FWP_E_SESSION_ABORTED",
        0x80320012 => "FWP_E_TIMEOUT",
        0x80320017 => "FWP_E_INVALID_FLAGS",
        0x80320020 => "FWP_E_INVALID_WEIGHT",
        0x80320025 => "FWP_E_INVALID_INTERVAL",
        0x80320027 => "FWP_E_TYPE_MISMATCH",
        0x80320028 => "FWP_E_OUT_OF_BOUNDS",
        0x8032002A => "FWP_E_INVALID_PARAMETER",
        _ => "see winerror.h / fwpmu.h",
    };
}
