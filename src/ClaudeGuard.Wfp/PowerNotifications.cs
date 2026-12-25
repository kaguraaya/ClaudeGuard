using System.Runtime.InteropServices;

namespace ClaudeGuard.Wfp;

public enum PowerChange
{
    /// <summary>The system is about to sleep or hibernate.</summary>
    Suspending,

    /// <summary>The system woke up (automatic or user resume).</summary>
    Resumed,
}

/// <summary>
/// Sleep and resume notifications (powrprof PowerRegisterSuspendResumeNotification with a
/// callback; Windows 8 and later, usable from a service without a window or a service
/// control handler). Event-driven: nothing runs between events. Callbacks only queue to the
/// thread pool.
/// </summary>
public sealed unsafe partial class PowerNotifications : IDisposable
{
    private const uint DeviceNotifyCallback = 2;
    private const uint PbtApmSuspend = 0x4;
    private const uint PbtApmResumeSuspend = 0x7;
    private const uint PbtApmResumeAutomatic = 0x12;

    private readonly Action<PowerChange> _handler;
    private readonly Lock _gate = new();
    private GCHandle _self;
    private nint _registration;
    private SubscribeParameters* _parameters;
    private bool _disposed;
    private int _lastWasResume;

    private PowerNotifications(Action<PowerChange> handler)
    {
        _handler = handler;
    }

    public static PowerNotifications Start(Action<PowerChange> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        var n = new PowerNotifications(handler);
        n._self = GCHandle.Alloc(n);
        try
        {
            // The parameter block must stay valid while registered: native memory, freed last.
            n._parameters = (SubscribeParameters*)NativeMemory.AllocZeroed((nuint)sizeof(SubscribeParameters));
            n._parameters->Callback = &OnPower;
            n._parameters->Context = (void*)GCHandle.ToIntPtr(n._self);
            nint h;
            var result = Power.PowerRegisterSuspendResumeNotification(DeviceNotifyCallback, n._parameters, &h);
            if (result != 0)
            {
                throw new System.ComponentModel.Win32Exception((int)result, $"PowerRegisterSuspendResumeNotification failed (0x{result:X8})");
            }

            n._registration = h;
        }
        catch
        {
            n.Dispose();
            throw;
        }

        return n;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            if (_registration != 0)
            {
                Power.PowerUnregisterSuspendResumeNotification(_registration);
                _registration = 0;
            }

            if (_parameters is not null)
            {
                NativeMemory.Free(_parameters);
                _parameters = null;
            }

            if (_self.IsAllocated)
            {
                _self.Free();
            }
        }
    }

    /// <summary>Maps a power broadcast type to a change; Windows may send both resume types for one wake.</summary>
    public static PowerChange? Map(uint type) => type switch
    {
        PbtApmSuspend => PowerChange.Suspending,
        PbtApmResumeSuspend or PbtApmResumeAutomatic => PowerChange.Resumed,
        _ => null,
    };

    [UnmanagedCallersOnly]
    private static uint OnPower(void* context, uint type, void* setting)
    {
        try
        {
            if (Map(type) is not { } change || GCHandle.FromIntPtr((nint)context).Target is not PowerNotifications self || self._disposed)
            {
                return 0;
            }

            // One wake usually brings ResumeAutomatic and then ResumeSuspend: report it once.
            var isResume = change == PowerChange.Resumed ? 1 : 0;
            if (Interlocked.Exchange(ref self._lastWasResume, isResume) == 1 && isResume == 1)
            {
                return 0;
            }

            ThreadPool.UnsafeQueueUserWorkItem(static s => s.Self.Dispatch(s.Change), (Self: self, Change: change), preferLocal: false);
        }
        catch
        {
            // Never let an exception cross back into the power manager's thread.
        }

        return 0;
    }

    private void Dispatch(PowerChange change)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            _handler(change);
        }
        catch
        {
            // The service re-checks state on its own schedule.
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SubscribeParameters
    {
        public delegate* unmanaged<void*, uint, void*, uint> Callback;
        public void* Context;
    }

    private static partial class Power
    {
        [LibraryImport("powrprof.dll")]
        public static partial uint PowerRegisterSuspendResumeNotification(uint flags, SubscribeParameters* recipient, nint* registrationHandle);

        [LibraryImport("powrprof.dll")]
        public static partial uint PowerUnregisterSuspendResumeNotification(nint registrationHandle);
    }
}
