using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;
using Rigging.Contracts.Mail;

namespace Rigging.Agent.Alerts;

/// <summary>One alert from the agent. <see cref="Urgent"/> for changes to its own power (tier 0).</summary>
internal sealed record AgentAlert(string Title, string Text, bool Urgent = true, bool Test = false);

/// <summary>How one try went. <see cref="Detail"/> is safe to show: never a server's reply, a path or a secret.</summary>
internal sealed record AlertResult(bool Delivered, string Detail, bool Retry);

/// <summary>Sends one alert to one target, once. Tests swap in their own.</summary>
internal interface IAlertTransport
{
    Task<AlertResult> SendAsync(AlertTarget target, AgentAlert alert, CancellationToken ct);
}

/// <summary>
/// The agent's alert senders, the same shapes as the control plane's (Rigging.Web/Alerts: AlertChannels,
/// AlertPayload and AlertNetwork): ntfy's JSON publish, Pushover's message API and one plain email over SMTP. Web
/// addresses are https only, and the connection is made only to allowed addresses (no loopback, link-local or
/// metadata; LAN only when the target allows it), checked on the address actually dialled.
/// </summary>
internal sealed class AlertTransport : IAlertTransport, IDisposable
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly HttpClient _internet;
    private readonly HttpClient _lan;
    private readonly TimeProvider _time;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolve;

    /// <param name="resolve">Looks up a mail server's addresses; tests swap in their own.</param>
    public AlertTransport(TimeProvider time, Func<bool, HttpMessageHandler>? handlers = null,
        Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null)
    {
        handlers ??= CreateHandler;
        _internet = new HttpClient(handlers(false)) { Timeout = Timeout };
        _lan = new HttpClient(handlers(true)) { Timeout = Timeout };
        _time = time;
        _resolve = resolve ?? ((host, ct) => System.Net.Dns.GetHostAddressesAsync(host, ct));
    }

    public static HttpMessageHandler CreateHandler(bool allowLan) => new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false,
        PooledConnectionLifetime = TimeSpan.Zero,
        ConnectCallback = (context, ct) => ConnectAsync(context, allowLan, ct),
    };

    public Task<AlertResult> SendAsync(AlertTarget target, AgentAlert alert, CancellationToken ct) => target.Channel switch
    {
        Contracts.AgentAlertChannels.Ntfy => NtfyAsync(target, alert, ct),
        Contracts.AgentAlertChannels.Pushover => PushoverAsync(target, alert, ct),
        _ => EmailAsync(target, alert, ct),
    };

    /// <summary>The title as sent, with the host's name.</summary>
    public static string Title(AlertTarget target, AgentAlert alert) => $"Rigging agent on {target.Label}: {alert.Title}";

    /// <summary>ntfy's JSON publish body (docs.ntfy.sh, "Publish as JSON"), as the control plane's.</summary>
    internal static byte[] NtfyBody(AlertTarget target, AgentAlert alert) => JsonSerializer.SerializeToUtf8Bytes(new
    {
        topic = target.Topic,
        title = Title(target, alert),
        message = alert.Text,
        priority = alert.Test ? 3 : alert.Urgent ? 5 : 4,
        tags = new[] { alert.Test ? "white_check_mark" : "warning" },
    }, Json);

    private async Task<AlertResult> NtfyAsync(AlertTarget target, AgentAlert alert, CancellationToken ct)
    {
        if (AlertTarget.HttpsProblem(target.Server ?? "", "ntfy server", target.AllowLan) is { } problem)
        {
            return new(false, problem, Retry: false);
        }

        var builder = new UriBuilder(target.Server!.Trim());
        builder.Path = builder.Path.TrimEnd('/') + "/";
        using var request = new HttpRequestMessage(HttpMethod.Post, builder.Uri) { Content = new ByteArrayContent(NtfyBody(target, alert)) };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        if (target.Token is { Length: > 0 } token)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return await PostAsync(target.AllowLan ? _lan : _internet, request, ct);
    }

    private async Task<AlertResult> PushoverAsync(AlertTarget target, AgentAlert alert, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, AlertTarget.PushoverUrl)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["token"] = target.AppToken ?? "",
                ["user"] = target.UserKey ?? "",
                ["title"] = Title(target, alert),
                ["message"] = alert.Text,
                ["priority"] = alert.Test ? "0" : "1",
            }),
        };
        return await PostAsync(_internet, request, ct);
    }

    private async Task<AlertResult> EmailAsync(AlertTarget target, AgentAlert alert, CancellationToken ct)
    {
        var to = target.To ?? "";
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromSeconds(30));
            // The name is resolved here and only allowed addresses are dialled, so a mail server name can't lead to
            // this host, link-local or metadata addresses (or the LAN, unless allowed). TLS still checks the name.
            var host = target.Host!;
            IPAddress[] found;
            try
            {
                found = IPAddress.TryParse(host.Trim('[', ']'), out var literal) ? [literal] : await _resolve(host, limit.Token);
            }
            catch (SocketException)
            {
                return new(false, "The mail server's name didn't resolve", Retry: true);
            }

            var usable = found.Where(a => OutboundAddresses.IsAllowed(a, target.AllowLan)).ToArray();
            if (usable.Length == 0)
            {
                return new(false, "Address not allowed (loopback, link-local, metadata, or LAN without \"Allow LAN addresses\")", Retry: false);
            }

            var server = new SmtpTarget(host, target.Port, target.Security!, target.Username, target.Password,
                target.From!, "Rigging agent", Addresses: usable);
            var body = alert.Text + "\r\n\r\nWhen: " + _time.GetUtcNow().UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)
                + " UTC\r\n\r\nThis host's Rigging agent sent this itself, to the alert target saved on the agent.";
            await SmtpConnection.SendAsync(server, new OutgoingMail(to, Title(target, alert), body), _time, limit.Token);
            return new(true, $"Sent to {MailAddresses.Mask(to)}", false);
        }
        catch (MailException exception)
        {
            return new(false, $"{MailAddresses.Mask(to)}: {exception.Message}", Retry: true);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(false, $"{MailAddresses.Mask(to)}: the mail server didn't answer within 30 seconds", Retry: true);
        }
    }

    private static async Task<AlertResult> PostAsync(HttpClient client, HttpRequestMessage request, CancellationToken ct)
    {
        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            var status = (int)response.StatusCode;
            var words = $"HTTP {status.ToString(CultureInfo.InvariantCulture)}";
            return response.IsSuccessStatusCode
                ? new(true, words, false)
                : new(false, words, Retry: status >= 500 || response.StatusCode is HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests);
        }
        catch (HttpRequestException exception) when (exception.InnerException is BlockedAddressException)
        {
            return new(false, "Address not allowed (loopback, link-local, metadata, or LAN without \"Allow LAN addresses\")", Retry: false);
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(false, $"No answer within {(int)Timeout.TotalSeconds} seconds", Retry: true);
        }
        catch (HttpRequestException)
        {
            // The type only: messages can carry the address.
            return new(false, "Couldn't connect or the certificate was refused", Retry: true);
        }
    }

    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, bool allowLan, CancellationToken ct)
    {
        var host = context.DnsEndPoint.Host;
        var addresses = IPAddress.TryParse(host.Trim('[', ']'), out var literal) ? [literal] : await System.Net.Dns.GetHostAddressesAsync(host, ct);
        var usable = addresses.Where(address => OutboundAddresses.IsAllowed(address, allowLan)).ToArray();
        if (usable.Length == 0)
        {
            throw new BlockedAddressException();
        }

        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(usable, context.DnsEndPoint.Port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        _internet.Dispose();
        _lan.Dispose();
    }

    private sealed class BlockedAddressException : IOException
    {
        public BlockedAddressException()
            : base("Alerts aren't sent to that address.")
        {
        }
    }
}
