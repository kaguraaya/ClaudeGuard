using System.Net;
using System.Net.Sockets;

namespace ClaudeGuard.Interop;

/// <summary>
/// Sends a raw DNS A-record query directly to a specific DNS server over UDP/53.
/// This deliberately bypasses the OS resolver so the health check proves that a
/// *specific* server (the one handed out by the VPN) is actually reachable and
/// answering, rather than relying on whatever resolver Windows happens to pick.
/// </summary>
internal static class DnsProbe
{
    public static async Task<bool> CanResolveAsync(IPAddress dnsServer, string queryName, int timeoutMs, CancellationToken cancellationToken)
    {
        try
        {
            byte[] query = BuildQuery(queryName);

            using var udp = new UdpClient();
            udp.Client.ReceiveTimeout = timeoutMs;

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(timeoutMs);

            await udp.SendAsync(query, query.Length, new IPEndPoint(dnsServer, 53)).WaitAsync(cts.Token);

            var receiveTask = udp.ReceiveAsync();
            var completed = await Task.WhenAny(receiveTask, Task.Delay(timeoutMs, cts.Token));
            if (completed != receiveTask)
            {
                return false;
            }

            var result = receiveTask.Result;
            // A valid DNS response echoes our transaction ID and sets the QR (response) bit.
            return result.Buffer.Length >= 4
                   && result.Buffer[0] == query[0]
                   && result.Buffer[1] == query[1]
                   && (result.Buffer[2] & 0x80) != 0;
        }
        catch
        {
            return false;
        }
    }

    private static byte[] BuildQuery(string name)
    {
        var id = (ushort)Random.Shared.Next(ushort.MinValue, ushort.MaxValue);
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);

        w.Write(SwapEndian(id));   // transaction id
        w.Write(SwapEndian((ushort)0x0100)); // standard query, recursion desired
        w.Write(SwapEndian((ushort)1)); // qdcount
        w.Write(SwapEndian((ushort)0)); // ancount
        w.Write(SwapEndian((ushort)0)); // nscount
        w.Write(SwapEndian((ushort)0)); // arcount

        foreach (var label in name.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = System.Text.Encoding.ASCII.GetBytes(label);
            w.Write((byte)bytes.Length);
            w.Write(bytes);
        }
        w.Write((byte)0); // root label

        w.Write(SwapEndian((ushort)1)); // QTYPE A
        w.Write(SwapEndian((ushort)1)); // QCLASS IN

        return ms.ToArray();
    }

    private static ushort SwapEndian(ushort value) => (ushort)((value << 8) | (value >> 8));
}
