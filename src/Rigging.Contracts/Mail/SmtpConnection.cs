using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Rigging.Contracts.Mail;

/// <summary>One plain-text email to one recipient.</summary>
internal sealed record OutgoingMail(string To, string Subject, string Body);

/// <summary>Where and how to send: the saved <see cref="MailSettings"/> with the password resolved.</summary>
/// <param name="Addresses">
/// When set, the only addresses dialled, already checked by the caller (the agent's alerts resolve the name themselves
/// and keep only allowed addresses). <see cref="Host"/> is still the name TLS checks the certificate against.
/// </param>
internal sealed record SmtpTarget(
    string Host, int Port, string Security, string? Username, string? Password, string FromAddress, string FromName,
    Func<X509Certificate2, X509Chain?, SslPolicyErrors, bool>? CheckCertificate = null,
    IReadOnlyList<IPAddress>? Addresses = null)
{
    // A record would print the password; never let it reach a log line.
    public override string ToString() => $"SmtpTarget {{ {Host}:{Port} }}";
}

/// <summary>
/// One SMTP conversation (RFC 5321) that delivers one email: connect, TLS (implicit, or STARTTLS, RFC 3207), sign in
/// with AUTH PLAIN or LOGIN, MAIL FROM, RCPT TO, DATA, QUIT. Written here rather than with
/// <c>System.Net.Mail.SmtpClient</c>, which can't do implicit TLS (port 465) and only checks certificates through a
/// process-wide callback. The server's certificate is checked like any https site's unless
/// <see cref="SmtpTarget.CheckCertificate"/> says otherwise. Nothing here logs.
/// </summary>
internal sealed class SmtpConnection : IAsyncDisposable
{
    private const int MaxLineLength = 2048;
    private const int MaxReplyLines = 100;

    private readonly TcpClient _tcp = new();
    private readonly byte[] _buffer = new byte[4096];
    private Stream _stream = Stream.Null;
    private int _start;
    private int _end;
    private bool _certificateRefused;

    /// <summary>Sends <paramref name="mail"/>. Throws <see cref="MailException"/>; cancelling throws <see cref="OperationCanceledException"/>.</summary>
    public static async Task SendAsync(SmtpTarget target, OutgoingMail mail, TimeProvider time, CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow();
        await using var connection = new SmtpConnection();
        try
        {
            await connection.RunAsync(target, mail, now, time, cancellationToken);
        }
        catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException && !cancellationToken.IsCancellationRequested)
        {
            throw new MailException(MailFailure.Connect, null, exception);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stream.DisposeAsync();
        _tcp.Dispose();
    }

    private async Task RunAsync(SmtpTarget target, OutgoingMail mail, DateTimeOffset now, TimeProvider time, CancellationToken cancellationToken)
    {
        var signIn = !string.IsNullOrEmpty(target.Username);
        if (signIn && target.Security == MailSettings.SecurityNone)
        {
            throw new MailException(MailFailure.Unencrypted);
        }

        if (target.Addresses is { } addresses)
        {
            await _tcp.ConnectAsync([.. addresses], target.Port, cancellationToken);
        }
        else
        {
            await _tcp.ConnectAsync(target.Host, target.Port, cancellationToken);
        }
        _stream = _tcp.GetStream();
        if (target.Security == MailSettings.SecurityTls)
        {
            await StartTlsAsync(target, cancellationToken);
        }

        Expect(await ReadReplyAsync(cancellationToken), MailFailure.Protocol, 220);
        var capabilities = await HelloAsync(cancellationToken);
        if (target.Security == MailSettings.SecurityStartTls)
        {
            if (!capabilities.Contains("STARTTLS"))
            {
                throw new MailException(MailFailure.NoStartTls);
            }

            await CommandAsync("STARTTLS", MailFailure.NoStartTls, cancellationToken, 220);
            // Anything the server sent before the handshake could have been injected on the way: refuse it.
            if (_start != _end)
            {
                throw new MailException(MailFailure.Protocol);
            }

            await StartTlsAsync(target, cancellationToken);
            capabilities = await HelloAsync(cancellationToken);
        }

        if (signIn)
        {
            await SignInAsync(capabilities, target.Username!, target.Password ?? string.Empty, cancellationToken);
        }

        await CommandAsync($"MAIL FROM:<{target.FromAddress}>", MailFailure.SenderRefused, cancellationToken, 250);
        await CommandAsync($"RCPT TO:<{mail.To}>", MailFailure.RecipientRefused, cancellationToken, 250, 251);
        await CommandAsync("DATA", MailFailure.MessageRefused, cancellationToken, 354);
        await WriteAsync(MailText.Build(target.FromAddress, target.FromName, mail, now) + "\r\n.\r\n", cancellationToken);
        Expect(await ReadReplyAsync(cancellationToken), MailFailure.MessageRefused, 250);

        // The email is accepted. Say goodbye politely, but nothing after this (a server that hangs up, never answers or
        // takes until the deadline) makes it a failure.
        try
        {
            using var quitTimeout = new CancellationTokenSource(QuitTimeout, time);
            using var goodbye = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, quitTimeout.Token);
            await WriteAsync("QUIT\r\n", goodbye.Token);
            await ReadReplyAsync(goodbye.Token);
        }
        catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException or MailException or OperationCanceledException)
        {
        }
    }

    /// <summary>How long to wait for the server's goodbye once the email is accepted.</summary>
    internal static readonly TimeSpan QuitTimeout = TimeSpan.FromSeconds(5);

    private async Task<HashSet<string>> HelloAsync(CancellationToken cancellationToken)
    {
        var local = (_tcp.Client.LocalEndPoint as IPEndPoint)?.Address;
        var name = local is null ? "[127.0.0.1]"
            : local.AddressFamily == AddressFamily.InterNetworkV6 && !local.IsIPv4MappedToIPv6 ? $"[IPv6:{local}]"
            : $"[{(local.IsIPv4MappedToIPv6 ? local.MapToIPv4() : local)}]";
        var lines = await CommandAsync($"EHLO {name}", MailFailure.Protocol, cancellationToken, 250);
        var capabilities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Skip(1))
        {
            var words = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (words.Length == 0)
            {
                continue;
            }

            capabilities.Add(words[0]);
            if (words[0].Equals("AUTH", StringComparison.OrdinalIgnoreCase))
            {
                capabilities.UnionWith(words.Skip(1).Select(mechanism => "AUTH=" + mechanism));
            }
        }

        return capabilities;
    }

    private async Task SignInAsync(HashSet<string> capabilities, string username, string password, CancellationToken cancellationToken)
    {
        if (capabilities.Contains("AUTH=PLAIN"))
        {
            var plain = Convert.ToBase64String(Encoding.UTF8.GetBytes($"\0{username}\0{password}"));
            await CommandAsync($"AUTH PLAIN {plain}", MailFailure.SignInRefused, cancellationToken, 235);
            return;
        }

        if (!capabilities.Contains("AUTH=LOGIN"))
        {
            throw new MailException(MailFailure.SignInUnsupported);
        }

        await CommandAsync("AUTH LOGIN", MailFailure.SignInRefused, cancellationToken, 334);
        await CommandAsync(Convert.ToBase64String(Encoding.UTF8.GetBytes(username)), MailFailure.SignInRefused, cancellationToken, 334);
        await CommandAsync(Convert.ToBase64String(Encoding.UTF8.GetBytes(password)), MailFailure.SignInRefused, cancellationToken, 235);
    }

    private async Task StartTlsAsync(SmtpTarget target, CancellationToken cancellationToken)
    {
        var tls = new SslStream(_stream, leaveInnerStreamOpen: false);
        _stream = tls;
        try
        {
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = target.Host,
                RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                {
                    var accepted = certificate is X509Certificate2 leaf && target.CheckCertificate is { } check
                        ? check(leaf, chain, errors)
                        : errors == SslPolicyErrors.None;
                    _certificateRefused |= !accepted;
                    return accepted;
                },
            }, cancellationToken);
        }
        catch (AuthenticationException exception)
        {
            throw new MailException(_certificateRefused ? MailFailure.Certificate : MailFailure.Tls, null, exception);
        }
    }

    private async Task<List<string>> CommandAsync(string command, MailFailure failure, CancellationToken cancellationToken, params int[] expected)
    {
        await WriteAsync(command + "\r\n", cancellationToken);
        var reply = await ReadReplyAsync(cancellationToken);
        Expect(reply, failure, expected);
        return reply.Lines;
    }

    private static void Expect((int Code, List<string> Lines) reply, MailFailure failure, params int[] expected)
    {
        if (!expected.Contains(reply.Code))
        {
            throw new MailException(failure, reply.Code);
        }
    }

    private async Task WriteAsync(string text, CancellationToken cancellationToken)
    {
        await _stream.WriteAsync(Encoding.UTF8.GetBytes(text), cancellationToken);
        await _stream.FlushAsync(cancellationToken);
    }

    /// <summary>A reply: its code and the text of each line (multi-line replies use <c>250-</c> until the last <c>250 </c>).</summary>
    private async Task<(int Code, List<string> Lines)> ReadReplyAsync(CancellationToken cancellationToken)
    {
        var lines = new List<string>();
        while (lines.Count < MaxReplyLines)
        {
            var line = await ReadLineAsync(cancellationToken);
            if (line.Length < 3 || !int.TryParse(line.AsSpan(0, 3), NumberStyles.None, CultureInfo.InvariantCulture, out var code) ||
                (line.Length > 3 && line[3] is not (' ' or '-')))
            {
                throw new MailException(MailFailure.Protocol);
            }

            lines.Add(line.Length > 4 ? line[4..] : string.Empty);
            if (line.Length == 3 || line[3] == ' ')
            {
                return (code, lines);
            }
        }

        throw new MailException(MailFailure.Protocol);
    }

    private async Task<string> ReadLineAsync(CancellationToken cancellationToken)
    {
        var line = new StringBuilder();
        while (true)
        {
            if (_start == _end)
            {
                _start = 0;
                _end = await _stream.ReadAsync(_buffer, cancellationToken);
                if (_end == 0)
                {
                    throw new MailException(MailFailure.Connect);
                }
            }

            var newline = Array.IndexOf(_buffer, (byte)'\n', _start, _end - _start);
            var stop = newline < 0 ? _end : newline;
            line.Append(Encoding.ASCII.GetString(_buffer, _start, stop - _start));
            _start = newline < 0 ? _end : newline + 1;
            if (line.Length > MaxLineLength)
            {
                throw new MailException(MailFailure.Protocol);
            }

            if (newline >= 0)
            {
                return line.ToString().TrimEnd('\r');
            }
        }
    }
}
