using System.Runtime.InteropServices;
using System.Text;

namespace ClaudeGuard.Wfp;

/// <summary>
/// One native allocation that holds every buffer a single WFP call needs (strings,
/// conditions, condition payloads). Freed in one go; nothing is pinned or GC-tracked.
/// </summary>
internal sealed unsafe class NativeArena : IDisposable
{
    private readonly byte* _base;
    private readonly nuint _capacity;
    private nuint _used;

    public NativeArena(nuint capacity)
    {
        _capacity = capacity;
        _base = (byte*)NativeMemory.AllocZeroed(capacity);
    }

    public void* Alloc(nuint size, nuint alignment = 8)
    {
        var aligned = (_used + (alignment - 1)) & ~(alignment - 1);
        if (aligned + size > _capacity)
        {
            throw new InvalidOperationException("NativeArena capacity exceeded");
        }

        _used = aligned + size;
        return _base + aligned;
    }

    public T* Alloc<T>(int count = 1) where T : unmanaged =>
        (T*)Alloc((nuint)(sizeof(T) * count), (nuint)Math.Min(sizeof(T), 8));

    public char* String(string? value)
    {
        if (value is null)
        {
            return null;
        }

        var p = (char*)Alloc((nuint)((value.Length + 1) * sizeof(char)), sizeof(char));
        value.AsSpan().CopyTo(new Span<char>(p, value.Length));
        p[value.Length] = '\0';
        return p;
    }

    public byte* Bytes(ReadOnlySpan<byte> value)
    {
        var p = (byte*)Alloc((nuint)Math.Max(value.Length, 1), 8);
        value.CopyTo(new Span<byte>(p, value.Length));
        return p;
    }

    public static nuint SizeFor(string? value) => value is null ? 0 : (nuint)((value.Length + 1) * 2 + 8);

    public void Dispose() => NativeMemory.Free(_base);
}
