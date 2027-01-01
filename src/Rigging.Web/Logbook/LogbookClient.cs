using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace Rigging.Web.Logbook;

/// <summary>
/// HomePort's answer to one Logbook request. <see cref="Status"/> is null for "no answer" (C5 §4): a connection
/// failure, or no complete answer within 30 seconds.
/// </summary>
internal sealed record LogbookAnswer(HttpStatusCode? Status, string? Code = null, JsonElement? Body = null,
    TimeSpan? RetryAfter = null, DateTimeOffset? Date = null)
{
    public static readonly LogbookAnswer None = new((HttpStatusCode?)null);

    public string? Text(string name) =>
        Body is { ValueKind: JsonValueKind.Object } body && body.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() : null;

    /// <summary>The status and code, for a log line or a page: never anything else HomePort wrote.</summary>
    public string Describe => Status is not { } status ? "no answer"
        : Code is null ? $"HTTP {(int)status}" : $"HTTP {(int)status} {Code}";
}

/// <summary>
/// The five Logbook routes of HomePort (C5 §3, §5 and §6). Never throws for HomePort's or the network's problems.
/// Redirects aren't followed and no request is logged (<see cref="LogbookSetup"/>), so the token only ever goes to the
/// address it was saved with.
/// </summary>
internal sealed class LogbookClient(IHttpClientFactory clients)
{
    public const string HttpName = "logbook";
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private const string Root = "api/admin/v1/logbook/";
    private const int MaxAnswerBytes = 16 * 1024;

    /// <summary>The most a <c>Retry-After</c> holds Rigging: HomePort asks for minutes, so a far longer one is wrong.</summary>
    public static readonly TimeSpan MaxRetryAfter = TimeSpan.FromHours(1);

    public Task<LogbookAnswer> SendEventAsync(Uri intake, string token, byte[] body, string signature, CancellationToken ct) =>
        CallAsync(HttpMethod.Post, intake, "events", token, body, "application/cloudevents+json", signature, ct);

    public Task<LogbookAnswer> RegisterAsync(Uri intake, string token, byte[] body, CancellationToken ct) =>
        CallAsync(HttpMethod.Post, intake, "sources", token, body, "application/json", null, ct);

    public Task<LogbookAnswer> StatusAsync(Uri intake, string token, string installId, CancellationToken ct) =>
        CallAsync(HttpMethod.Get, intake, "sources/" + installId, token, null, null, null, ct);

    public Task<LogbookAnswer> RevokeOwnTokenAsync(Uri intake, string token, CancellationToken ct) =>
        CallAsync(HttpMethod.Delete, intake, "sources/me", token, null, null, null, ct);

    private async Task<LogbookAnswer> CallAsync(HttpMethod method, Uri intake, string path, string token, byte[]? body,
        string? mediaType, string? signature, CancellationToken ct)
    {
        var url = new Uri($"{intake.GetLeftPart(UriPartial.Path).TrimEnd('/')}/{Root}{path}");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(Timeout);
        try
        {
            using var request = new HttpRequestMessage(method, url);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (body is not null)
            {
                request.Content = new ByteArrayContent(body);
                request.Content.Headers.ContentType = new MediaTypeHeaderValue(mediaType!);
            }

            if (signature is not null)
            {
                request.Headers.TryAddWithoutValidation("Logbook-Signature", signature);
            }

            using var client = clients.CreateClient(HttpName);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            var json = await ReadAsync(response, timeout.Token);
            var code = !response.IsSuccessStatusCode && json is { ValueKind: JsonValueKind.Object } problem
                && problem.TryGetProperty("code", out var value) && value.ValueKind == JsonValueKind.String
                ? Code(value.GetString()!) : null;
            var wait = response.Headers.RetryAfter is { } retry
                ? retry.Delta ?? (retry.Date is { } at && response.Headers.Date is { } now ? at - now : null)
                : null;
            if (wait > MaxRetryAfter)
            {
                wait = MaxRetryAfter;
            }

            return new LogbookAnswer(response.StatusCode, code, json, wait > TimeSpan.Zero ? wait : null, response.Headers.Date);
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException
            || (exception is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return LogbookAnswer.None;
        }
    }

    // A small JSON answer, or null. A body cut off by the network throws, and then the whole call had no complete answer.
    private static async Task<JsonElement?> ReadAsync(HttpResponseMessage response, CancellationToken ct)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[MaxAnswerBytes + 1];
        var length = await stream.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, ct);
        if (length is 0 or > MaxAnswerBytes)
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(buffer.AsMemory(0, length));
            return document.RootElement.Clone();
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // A stable code is a short word; anything else is someone's text and stays out of logs and pages.
    private static string? Code(string code) =>
        code.Length is > 0 and <= 40 && code.All(c => char.IsAsciiLetterLower(c) || c is '.' or '-') ? code : null;

    /// <summary>
    /// The intake address as saved: https, or plain http only to this computer or a one-word name, as on a private Docker
    /// network (C5 §2.1).
    /// </summary>
    public static bool TryParseIntake(string? text, out Uri? url)
    {
        if (!Settings.HomePortSettings.TryParseUrl(text, out url))
        {
            return false;
        }

        if (url!.Scheme == Uri.UriSchemeHttps || url.IsLoopback
            || (url.HostNameType == UriHostNameType.Dns && !url.Host.Contains('.', StringComparison.Ordinal)))
        {
            return true;
        }

        url = null;
        return false;
    }

    /// <summary>
    /// Rigging's public address in the one form C5 §5.2 takes (<c>https://host[:port]</c>), or null when it can't be: it
    /// must be https, on a DNS name or IPv4 address.
    /// </summary>
    public static string? SourceUrl(Uri? publicUrl)
    {
        if (publicUrl is null || publicUrl.Scheme != Uri.UriSchemeHttps
            || publicUrl.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4))
        {
            return null;
        }

        var host = publicUrl.IdnHost.ToLowerInvariant().TrimEnd('.');
        var url = "https://" + host + (publicUrl.Port == 443 ? "" : ":" + publicUrl.Port.ToString(CultureInfo.InvariantCulture));
        return IsCanonicalUrl(url) ? url : null;
    }

    // HomePort's own rule for a sourceUrl, so a registration is never refused for its form.
    internal static bool IsCanonicalUrl(string url)
    {
        if (url.Length > 256 || !url.StartsWith("https://", StringComparison.Ordinal))
        {
            return false;
        }

        var host = url["https://".Length..];
        var colon = host.IndexOf(':', StringComparison.Ordinal);
        if (colon >= 0)
        {
            var port = host[(colon + 1)..];
            host = host[..colon];
            if (port.Length is 0 or > 5 || port[0] == '0' || !port.All(char.IsAsciiDigit)
                || int.Parse(port, CultureInfo.InvariantCulture) is > 65535 or 443)
            {
                return false;
            }
        }

        if (host.Length is 0 or > 253)
        {
            return false;
        }

        var labels = host.Split('.');
        if (labels[^1].Length > 0 && labels[^1].All(char.IsAsciiDigit))
        {
            return labels.Length == 4 && labels.All(label => label.Length is >= 1 and <= 3 && label.All(char.IsAsciiDigit)
                && (label.Length == 1 || label[0] != '0') && int.Parse(label, CultureInfo.InvariantCulture) <= 255);
        }

        return labels.All(label => label.Length is >= 1 and <= 63 && label[0] != '-' && label[^1] != '-'
            && label.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-'));
    }
}
