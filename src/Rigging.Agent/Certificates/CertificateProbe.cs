using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Rigging.Contracts;

namespace Rigging.Agent.Certificates;

/// <summary>
/// <c>cert.status</c>: opens a TLS connection to an address, reads the certificate it presents and closes again. The
/// chain is checked but never enforced, so a broken certificate is reported instead of failing the probe.
/// </summary>
internal static class CertificateProbe
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    /// <summary>Whether <paramref name="host"/> is a DNS name or IP address and <paramref name="port"/> a TCP port.</summary>
    public static bool IsValidTarget(string? host, int port) =>
        port is >= 1 and <= 65535
        && host is { Length: > 0 and <= 253 }
        && Uri.CheckHostName(host) is UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6;

    /// <exception cref="ArgumentException">The host or port isn't valid (<see cref="IsValidTarget"/>).</exception>
    public static async Task<CertificateStatus> ProbeAsync(string host, int port, CancellationToken ct)
    {
        if (!IsValidTarget(host, port))
            throw new ArgumentException("The host must be a DNS name or IP address and the port 1 to 65535.", nameof(host));

        var address = host.Trim('[', ']');
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(Timeout);
        Presented? presented = null;
        try
        {
            using var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(address, port, timeout.Token);
            await using var tls = new SslStream(new NetworkStream(socket, ownsSocket: false), leaveInnerStreamOpen: false);
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = address,
                // Record what was presented and carry on: the probe reports a bad certificate, it doesn't reject it.
                // Nothing is sent over this connection, so accepting it can't leak anything.
#pragma warning disable CA5359
                RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                {
                    presented = Presented.From(certificate, chain, errors);
                    return true;
                },
#pragma warning restore CA5359
            }, timeout.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return presented?.ToStatus(host, port, "timed out during the TLS handshake")
                ?? Unreachable(host, port, $"no answer within {Timeout.TotalSeconds:0} seconds");
        }
        catch (SocketException e)
        {
            return Unreachable(host, port, Describe(e.SocketErrorCode));
        }
        catch (Exception e) when (e is AuthenticationException or IOException or CryptographicException)
        {
            return presented?.ToStatus(host, port, "the TLS handshake failed")
                ?? new CertificateStatus(host, port, true, null, [], null, false, "the TLS handshake failed");
        }

        return presented?.ToStatus(host, port, null)
            ?? new CertificateStatus(host, port, true, null, [], null, false, "no certificate was presented");
    }

    private static CertificateStatus Unreachable(string host, int port, string problem) =>
        new(host, port, false, null, [], null, false, problem);

    private static string Describe(SocketError error) => error switch
    {
        SocketError.ConnectionRefused => "connection refused",
        SocketError.HostNotFound or SocketError.NoData => "the name doesn't resolve",
        SocketError.TimedOut => "connection timed out",
        SocketError.HostUnreachable or SocketError.NetworkUnreachable => "host unreachable",
        _ => "connection failed",
    };

    // What the server presented, copied inside the validation callback (the certificate and chain don't outlive it).
    private sealed record Presented(
        string Issuer, IReadOnlyList<string>? Names, DateTimeOffset NotBefore, DateTimeOffset NotAfter, SslPolicyErrors Errors,
        IReadOnlyList<string> ChainProblems)
    {
        public static Presented? From(X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
        {
            if (certificate is null)
                return null;

            using var owned = certificate is X509Certificate2 ? null : X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
            var leaf = owned ?? (X509Certificate2)certificate;
            var names = SubjectAltNames(leaf);
            var chainProblems = (chain?.ChainStatus ?? [])
                .Select(s => s.Status)
                .Where(s => s != X509ChainStatusFlags.NoError)
                .Distinct()
                .Select(s => s.ToString())
                .ToList();
            return new Presented(leaf.Issuer, names, new DateTimeOffset(leaf.NotBefore.ToUniversalTime(), TimeSpan.Zero),
                new DateTimeOffset(leaf.NotAfter.ToUniversalTime(), TimeSpan.Zero), errors, chainProblems);
        }

        // The subjectAltName identities (DNS names, then IP addresses), or null when the extension can't be decoded
        // (the server sent garbage).
        private static List<string>? SubjectAltNames(X509Certificate2 leaf)
        {
            try
            {
                var extensions = leaf.Extensions
                    .Where(e => e.Oid?.Value == "2.5.29.17")
                    .Select(e => e as X509SubjectAlternativeNameExtension ?? new X509SubjectAlternativeNameExtension(e.RawData, e.Critical))
                    .ToList();
                return [.. extensions.SelectMany(e => e.EnumerateDnsNames())
                    .Concat(extensions.SelectMany(e => e.EnumerateIPAddresses()).Select(ip => ip.ToString()))
                    .Distinct(StringComparer.OrdinalIgnoreCase)];
            }
            catch (CryptographicException)
            {
                return null;
            }
        }

        public CertificateStatus ToStatus(string host, int port, string? failure)
        {
            var problems = new List<string>();
            if (failure is not null)
                problems.Add(failure);
            if (Names is null)
                problems.Add("unreadable subjectAltName");
            if (NotAfter < DateTimeOffset.UtcNow)
                problems.Add("expired");
            if (Errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
                problems.Add($"not valid for {host}");
            if (Errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors))
                problems.Add(ChainProblems.Count > 0 ? $"untrusted chain ({string.Join(", ", ChainProblems)})" : "untrusted chain");

            var valid = Errors == SslPolicyErrors.None && failure is null;
            return new CertificateStatus(host, port, true, Issuer, Names ?? [], NotAfter, valid && Names is not null,
                problems.Count > 0 ? string.Join("; ", problems) : null, NotBefore);
        }
    }
}
