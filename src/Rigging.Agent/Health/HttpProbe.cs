using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Rigging.Contracts;

namespace Rigging.Agent.Health;

/// <summary>
/// <c>probe.http</c> (contract C25): a plain <c>GET</c> of a path on a port a running container publishes, at the host's
/// own LAN address, or where the agent doesn't know it, at the host's address on a Docker bridge network
/// (<see cref="Gateway"/>), for ports published on every address. The control plane picks the container, the port and
/// the path, never the address: that's the agent's own, and the port has to be one Docker publishes there. The request carries nothing but the <c>Host</c> header, no
/// redirect is followed, no proxy is used, and only the status line of the answer is read. It speaks to the socket
/// itself so that all of that stays true.
/// </summary>
internal sealed class HttpProbe(Func<IAgentOperations> operations, Func<IReadOnlyList<string>> addresses)
{
    private const int Parallelism = 16;

    // "HTTP/1.1 200" and what ends it: all that's ever kept of an answer.
    private const int StatusLine = 13;

    // The most of interim responses (103 Early Hints, say) that's read past to reach the answer.
    private const int MaxInterim = 8 * 1024;

    private int _busy;

    /// <summary>The most one target takes, both ways of asking included.</summary>
    internal TimeSpan TargetTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>The most a whole request takes; what isn't answered by then is left out.</summary>
    internal TimeSpan RoundTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Opens the TCP connection (replaced in tests).</summary>
    internal Func<IPEndPoint, CancellationToken, ValueTask<Stream>> Connect { get; init; } = DialAsync;

    /// <summary>
    /// The host's address on a Docker bridge network the agent is on, as Docker names it; asked only when no LAN address
    /// is known.
    /// </summary>
    public Func<CancellationToken, Task<string?>> Gateway { get; init; } = _ => Task.FromResult<string?>(null);

    public async Task<HttpProbeReport> ProbeAsync(IReadOnlyList<HttpProbeTarget> targets, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(targets);

        // One round at a time, so however often it's asked there are never more than Parallelism requests out.
        if (Interlocked.Exchange(ref _busy, 1) != 0)
        {
            return new HttpProbeReport([]);
        }

        try
        {
            var lan = LanAddresses.Of(addresses()).Select(IPAddress.Parse).ToList();
            var answers = new ConcurrentBag<HttpProbeAnswer>();
            using var round = CancellationTokenSource.CreateLinkedTokenSource(ct);
            round.CancelAfter(RoundTimeout);
            try
            {
                var gateway = lan.Count == 0 && IPAddress.TryParse(await Gateway(round.Token), out var bridge) ? bridge : null;
                var options = new ParallelOptions { MaxDegreeOfParallelism = Parallelism, CancellationToken = round.Token };
                await Parallel.ForEachAsync(targets.Take(ProbeHttpArgs.MaxTargets).Distinct(), options, async (target, token) =>
                {
                    try
                    {
                        answers.Add(await AnswerAsync(target, lan, gateway, token));
                    }
                    catch (Exception e) when (e is not OperationCanceledException || !token.IsCancellationRequested)
                    {
                        // Docker couldn't be asked about this one: not checked.
                    }
                });
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                // Out of time: what has answered goes back.
            }

            return new HttpProbeReport([.. answers]);
        }
        finally
        {
            Volatile.Write(ref _busy, 0);
        }
    }

    private async Task<HttpProbeAnswer> AnswerAsync(HttpProbeTarget target, List<IPAddress> lan, IPAddress? gateway, CancellationToken ct)
    {
        var refused = new HttpProbeAnswer(target, HttpProbeOutcome.NotPublished);
        if (!HealthPaths.IsValid(target.Path)
            || await operations().InventoryGetAsync(target.Container, ct) is not { State: ContainerState.Running, Inspected: true } container)
        {
            return refused;
        }

        var bindings = container.Ports
            .Where(p => p.HostPort == target.Port && string.Equals(p.Protocol, "tcp", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (bindings.Count == 0)
        {
            return refused;
        }

        var noAddress = new HttpProbeAnswer(target, HttpProbeOutcome.NoAddress);
        List<IPAddress> hosts = lan.Count > 0 ? lan : gateway is null ? [] : [gateway];
        if (hosts.Count == 0)
        {
            return noAddress;
        }

        // An empty host IP is what older Docker writes for "every IPv4 address". A port on 127.0.0.1, or on some other
        // address of the host, isn't on the LAN address. Through a bridge only ports on every address are asked.
        if (hosts.FirstOrDefault(a => bindings.Any(b => b.HostIp is "" or "0.0.0.0" || (lan.Count > 0 && b.HostIp == a.ToString())))
            is not { } address)
        {
            // Without the LAN address, a port published on one of the host's addresses may or may not be on it.
            return lan.Count == 0 && bindings.Any(b => !IPAddress.TryParse(b.HostIp, out var bound) || !IPAddress.IsLoopback(bound))
                ? noAddress
                : refused;
        }

        var endpoint = new IPEndPoint(address, target.Port);
        var url = new Uri($"http://{endpoint}{target.Path}");
        var request = Encoding.ASCII.GetBytes(
            $"GET {url.PathAndQuery} HTTP/1.1\r\nHost: {url.Authority}\r\nConnection: close\r\n\r\n");
        var tlsFirst = bindings.Any(b => b.ContainerPort is 443 or 8443 or 9443);
        return await AskAsync(target, endpoint, request, tlsFirst, throughBridge: lan.Count == 0, ct);
    }

    // Plain first (TLS first on the usual TLS ports), then the other way when something accepted the connection but
    // didn't answer in HTTP. A 400 to the plain request is also what many TLS servers say to it, so TLS is tried then too,
    // and its answer counts if there is one.
    private async Task<HttpProbeAnswer> AskAsync(
        HttpProbeTarget target, IPEndPoint endpoint, byte[] request, bool tlsFirst, bool throughBridge, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TargetTimeout);
        var started = Stopwatch.GetTimestamp();
        var connected = false;
        HttpProbeAnswer? refusedPlain = null;
        foreach (var tls in (bool[])[tlsFirst, !tlsFirst])
        {
            try
            {
                await using var stream = await Connect(endpoint, limit.Token);
                connected = true;
                var status = tls
                    ? await AskTlsAsync(stream, endpoint.Address, request, limit.Token)
                    : await AskOverAsync(stream, request, limit.Token);
                if (status is { } code)
                {
                    var answer = new HttpProbeAnswer(target, HttpProbeOutcome.Answered, code,
                        (int)Stopwatch.GetElapsedTime(started).TotalMilliseconds);
                    if (tls || tlsFirst || code != 400)
                    {
                        return answer;
                    }

                    refusedPlain = answer;
                }
            }
            catch (SocketException e) when (!connected)
            {
                // Through a bridge address a refusal may be the host's firewall, so it says nothing about the app.
                return new HttpProbeAnswer(target, e.SocketErrorCode == SocketError.ConnectionRefused && !throughBridge
                    ? HttpProbeOutcome.Refused
                    : HttpProbeOutcome.Unreachable);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                return refusedPlain
                    ?? new HttpProbeAnswer(target, connected ? HttpProbeOutcome.NoAnswer : HttpProbeOutcome.Unreachable);
            }
            catch (Exception e) when (e is IOException or SocketException or AuthenticationException or CryptographicException)
            {
                // Closed or garbled: try the other way.
            }
        }

        return refusedPlain ?? new HttpProbeAnswer(target, HttpProbeOutcome.NoAnswer);
    }

    private static async Task<int?> AskTlsAsync(Stream stream, IPAddress address, byte[] request, CancellationToken ct)
    {
        await using var tls = new SslStream(stream, leaveInnerStreamOpen: false);
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = address.ToString(),
            // A self-signed certificate is normal on a LAN address, and nothing secret is sent: only whether the app
            // answers is read back.
#pragma warning disable CA5359
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
#pragma warning restore CA5359
            // Whatever the certificate points at is never fetched: this must reach the one port and nothing else.
            CertificateChainPolicy = new X509ChainPolicy { DisableCertificateDownloads = true, RevocationMode = X509RevocationMode.NoCheck },
        }, ct);
        return await AskOverAsync(tls, request, ct);
    }

    // The status code of the answer, or null when it isn't HTTP/1. Interim responses come before it and are read past;
    // nothing after the answer's first line is read.
    private static async Task<int?> AskOverAsync(Stream stream, byte[] request, CancellationToken ct)
    {
        await stream.WriteAsync(request, ct);
        await stream.FlushAsync(ct);
        var line = new byte[StatusLine];
        var next = new byte[1];
        var left = MaxInterim;
        while (true)
        {
            var length = 0;
            while (length < line.Length)
            {
                var read = await stream.ReadAsync(line.AsMemory(length), ct);
                length += read;
                // Something other than HTTP (a TLS alert, say) isn't waited on for more of it.
                if (read == 0 || !"HTTP/"u8.StartsWith(line.AsSpan(0, Math.Min(length, 5))))
                {
                    break;
                }
            }

            var code = Status(line.AsSpan(0, length));
            // 101 answers an upgrade, which wasn't asked for: nothing follows it.
            if (code is not (>= 100 and < 200) or 101)
            {
                return code;
            }

            // Past the interim response's blank line, a byte at a time so that no more than it is taken.
            var (second, last) = (line[length - 2], line[length - 1]);
            while (true)
            {
                if (left-- == 0 || await stream.ReadAsync(next, ct) == 0)
                {
                    return null;
                }

                if (next[0] == '\n' && (last == '\n' || (last == '\r' && second == '\n')))
                {
                    break;
                }

                (second, last) = (last, next[0]);
            }
        }
    }

    internal static int? Status(ReadOnlySpan<byte> line) =>
        line.Length >= 12 && line.StartsWith("HTTP/1."u8) && line[7] is (byte)'0' or (byte)'1' && line[8] == ' '
        && char.IsAsciiDigit((char)line[9]) && char.IsAsciiDigit((char)line[10]) && char.IsAsciiDigit((char)line[11])
        && (line.Length == 12 || line[12] is (byte)' ' or (byte)'\r' or (byte)'\n')
        && ((line[9] - '0') * 100) + ((line[10] - '0') * 10) + (line[11] - '0') is var code and >= 100 and <= 599
            ? code
            : null;

    private static async ValueTask<Stream> DialAsync(IPEndPoint endpoint, CancellationToken ct)
    {
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(endpoint, ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
