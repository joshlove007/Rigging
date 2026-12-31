using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Rigging.Agent.Acme;

/// <summary>A tiny DNS client over UDP (RFC 1035): one question, TXT or NS answers, nothing cached.</summary>
internal static class DnsWire
{
    public const ushort Txt = 16;
    public const ushort Ns = 2;

    /// <summary>The query for <paramref name="name"/>; <paramref name="recursive"/> sets RD.</summary>
    public static byte[] Query(ushort id, string name, ushort type, bool recursive)
    {
        var packet = new List<byte>(64);
        Span<byte> header = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header, id);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..], (ushort)(recursive ? 0x0100 : 0));
        BinaryPrimitives.WriteUInt16BigEndian(header[4..], 1);
        packet.AddRange(header.ToArray());
        foreach (var label in name.TrimEnd('.').Split('.'))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            if (bytes.Length is 0 or > 63)
            {
                throw new ArgumentException("A DNS label is 1 to 63 characters.", nameof(name));
            }

            packet.Add((byte)bytes.Length);
            packet.AddRange(bytes);
        }

        packet.Add(0);
        packet.AddRange([(byte)(type >> 8), (byte)type, 0, 1]);
        return [.. packet];
    }

    /// <summary>
    /// The answers of <paramref name="type"/> in a response to query <paramref name="id"/>: TXT strings joined, NS
    /// names. Null when it isn't an answer to that query, or it's an error other than "no such name".
    /// </summary>
    public static IReadOnlyList<string>? Answers(ReadOnlySpan<byte> response, ushort id, ushort type)
    {
        try
        {
            if (response.Length < 12 || BinaryPrimitives.ReadUInt16BigEndian(response) != id)
            {
                return null;
            }

            var flags = BinaryPrimitives.ReadUInt16BigEndian(response[2..]);
            var rcode = flags & 0x000F;
            if ((flags & 0x8000) == 0 || (rcode != 0 && rcode != 3))
            {
                return null;
            }

            var questions = BinaryPrimitives.ReadUInt16BigEndian(response[4..]);
            var answers = BinaryPrimitives.ReadUInt16BigEndian(response[6..]);
            var at = 12;
            for (var q = 0; q < questions; q++)
            {
                ReadName(response, ref at);
                at += 4;
            }

            var found = new List<string>();
            for (var a = 0; a < answers; a++)
            {
                ReadName(response, ref at);
                var rtype = BinaryPrimitives.ReadUInt16BigEndian(response[at..]);
                var length = BinaryPrimitives.ReadUInt16BigEndian(response[(at + 8)..]);
                at += 10;
                var data = response.Slice(at, length);
                if (rtype == type && type == Txt)
                {
                    var text = new StringBuilder();
                    for (var i = 0; i < data.Length;)
                    {
                        var n = data[i];
                        text.Append(Encoding.ASCII.GetString(data.Slice(i + 1, n)));
                        i += n + 1;
                    }

                    found.Add(text.ToString());
                }
                else if (rtype == type && type == Ns)
                {
                    var inner = at;
                    found.Add(ReadName(response, ref inner));
                }

                at += length;
            }

            return found;
        }
        catch (Exception e) when (e is ArgumentOutOfRangeException or IndexOutOfRangeException or InvalidDataException)
        {
            return null;
        }
    }

    // A name, following compression pointers (at most 16, so a loop can't hang it).
    private static string ReadName(ReadOnlySpan<byte> packet, ref int at)
    {
        var labels = new List<string>();
        var position = at;
        var jumped = false;
        for (var hops = 0; ; hops++)
        {
            var length = packet[position];
            if (length == 0)
            {
                if (!jumped)
                {
                    at = position + 1;
                }

                return string.Join('.', labels).ToLowerInvariant();
            }

            if ((length & 0xC0) == 0xC0)
            {
                if (hops > 16)
                {
                    throw new InvalidDataException("Too many name pointers.");
                }

                if (!jumped)
                {
                    at = position + 2;
                }

                position = ((length & 0x3F) << 8) | packet[position + 1];
                jumped = true;
                continue;
            }

            labels.Add(Encoding.ASCII.GetString(packet.Slice(position + 1, length)));
            position += length + 1;
        }
    }

    /// <summary>Asks <paramref name="server"/> once; null when it doesn't answer in time or the answer is unusable.</summary>
    public static async Task<IReadOnlyList<string>?> AskAsync(IPEndPoint server, string name, ushort type, bool recursive, TimeSpan timeout, CancellationToken ct)
    {
        var id = (ushort)RandomNumberGenerator.GetInt32(ushort.MaxValue + 1);
        // Bound to the loopback when asking the loopback, so tests listen on nothing else.
        var local = IPAddress.IsLoopback(server.Address)
            ? new IPEndPoint(server.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, 0)
            : new IPEndPoint(server.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        using var udp = new UdpClient(local);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try
        {
            await udp.SendAsync(Query(id, name, type, recursive), server, limit.Token);
            while (true)
            {
                var reply = await udp.ReceiveAsync(limit.Token);
                if (!reply.RemoteEndPoint.Equals(server))
                {
                    continue;
                }

                if (Answers(reply.Buffer, id, type) is { } answers)
                {
                    return answers;
                }
            }
        }
        catch (Exception e) when (e is SocketException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return null;
        }
    }
}

/// <summary>
/// Checks a challenge record where the CA will look: finds the zone's name servers through a recursive resolver (the
/// host's, from <c>/etc/resolv.conf</c>), then asks each of them directly, without recursion. Visible only once every
/// server that answers has the value. With no resolver to ask it can't tell, so it says visible and leaves it to the CA.
/// </summary>
internal sealed class AuthoritativeDnsPropagation(
    Func<IReadOnlyList<IPEndPoint>> resolvers, Func<string, CancellationToken, Task<IPAddress[]>> addresses, TextWriter log,
    int port = 53)
    : IDnsPropagation
{
    private static readonly TimeSpan Ask = TimeSpan.FromSeconds(3);

    public static AuthoritativeDnsPropagation FromSystem(TextWriter log) =>
        new(() => ResolvConf("/etc/resolv.conf"), System.Net.Dns.GetHostAddressesAsync, log);

    /// <summary>The <c>nameserver</c> lines of a resolv.conf, on port 53.</summary>
    public static IReadOnlyList<IPEndPoint> ResolvConf(string path)
    {
        try
        {
            return [.. File.ReadLines(path)
                .Select(l => l.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                .Where(p => p is ["nameserver", _, ..])
                .Select(p => IPAddress.TryParse(p[1].Split('%')[0], out var a) ? new IPEndPoint(a, 53) : null)
                .OfType<IPEndPoint>()
                .Take(3)];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    public async Task<bool> VisibleAsync(string fqdn, string value, CancellationToken ct)
    {
        var recursive = resolvers();
        if (recursive.Count == 0)
        {
            log.WriteLine("ACME: no DNS resolver to check propagation with; leaving it to the CA.");
            return true;
        }

        var servers = await NameServersAsync(recursive, fqdn, ct);
        if (servers.Count == 0)
        {
            return false;
        }

        var answered = 0;
        foreach (var server in servers)
        {
            if (await DnsWire.AskAsync(server, fqdn, DnsWire.Txt, recursive: false, Ask, ct) is not { } texts)
            {
                continue;
            }

            answered++;
            if (!texts.Contains(value, StringComparer.Ordinal))
            {
                return false;
            }
        }

        return answered > 0;
    }

    // The NS of the closest enclosing zone: ask for NS at the name, then each parent, until one has them.
    private async Task<IReadOnlyList<IPEndPoint>> NameServersAsync(IReadOnlyList<IPEndPoint> recursive, string fqdn, CancellationToken ct)
    {
        var labels = fqdn.TrimEnd('.').Split('.');
        for (var i = 1; i < labels.Length - 1; i++)
        {
            var zone = string.Join('.', labels[i..]);
            foreach (var resolver in recursive)
            {
                if (await DnsWire.AskAsync(resolver, zone, DnsWire.Ns, recursive: true, Ask, ct) is not { } names)
                {
                    continue;
                }

                if (names.Count == 0)
                {
                    break;
                }

                var endpoints = new List<IPEndPoint>();
                foreach (var name in names.Take(8))
                {
                    try
                    {
                        endpoints.AddRange((await addresses(name, ct)).Where(a => a.AddressFamily == AddressFamily.InterNetwork).Take(1)
                            .Select(a => new IPEndPoint(a, port)));
                    }
                    catch (SocketException)
                    {
                        // A name server that can't be found is skipped; the others still count.
                    }
                }

                return endpoints;
            }
        }

        return [];
    }
}
