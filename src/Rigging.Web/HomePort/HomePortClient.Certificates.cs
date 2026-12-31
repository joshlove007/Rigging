using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Rigging.Contracts;
using Rigging.Web.Wiring;

namespace Rigging.Web.HomePort;

/// <summary>
/// One answer from HomePort's admin API, for the certificate calls: the status and problem <c>code</c>, the body when it
/// was a success, the <c>ETag</c> (from the header, or the body of a 412), and <c>Retry-After</c>. A 409's
/// <see cref="Detail"/> is HomePort's <c>detail</c>, or its <c>title</c> without one: words for people, never parsed.
/// <see cref="Problem"/> is set only when no answer came at all (or it couldn't be read), in Rigging's own words.
/// </summary>
internal sealed record HomePortAnswer(
    HttpStatusCode? Status, string? Code, JsonElement? Root, string? ETag, TimeSpan? RetryAfter, string? Problem, bool Replayed = false,
    string? Detail = null, string? Name = null)
{
    public bool Ok => Status is { } s && (int)s is >= 200 and < 300 && Problem is null;

    public int StatusCode => Status is { } s ? (int)s : 0;
}

public sealed partial class HomePortClient
{
    internal const string CapabilitiesPath = "api/admin/v1/gate/capabilities";
    internal const string CertificatesPath = "api/admin/v1/certificates";

    /// <summary>A PUT runs every check of the chain, so it gets longer than a read.</summary>
    internal TimeSpan WriteTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Sends one request to HomePort's admin API and reads the answer. Never throws for HomePort's or the network's
    /// problems; only <paramref name="ct"/> being cancelled propagates.
    /// </summary>
    internal async Task<HomePortAnswer> SendAsync(
        Uri baseUrl, string token, HttpMethod method, string path, object? body, CancellationToken ct,
        string? idempotencyKey = null, string? ifMatch = null)
    {
        if (CheckSettings(baseUrl, token) is { } settingsProblem)
        {
            return new HomePortAnswer(null, null, null, null, null, settingsProblem);
        }

        var url = new Uri($"{baseUrl.GetLeftPart(UriPartial.Path).TrimEnd('/')}/{path}");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var limit = method == HttpMethod.Get ? Timeout : WriteTimeout;
        timeout.CancelAfter(limit);
        try
        {
            using var request = new HttpRequestMessage(method, url);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/problem+json"));
            if (idempotencyKey is not null)
            {
                request.Headers.TryAddWithoutValidation("Idempotency-Key", idempotencyKey);
            }

            if (ifMatch is not null)
            {
                request.Headers.TryAddWithoutValidation("If-Match", ifMatch);
            }

            if (body is not null)
            {
                request.Content = JsonContent.Create(body, options: CertificateJson);
            }

            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            var status = response.StatusCode;
            var etag = response.Headers.ETag?.ToString()
                ?? (response.Headers.TryGetValues("ETag", out var raw) ? raw.FirstOrDefault() : null);
            var retryAfter = response.Headers.RetryAfter is { } after
                ? after.Delta ?? (after.Date is { } date ? date - time.GetUtcNow() : null)
                : null;
            var replayed = response.Headers.TryGetValues("Idempotency-Replayed", out var flags)
                && flags.Any(f => string.Equals(f, "true", StringComparison.OrdinalIgnoreCase));
            if (!response.IsSuccessStatusCode)
            {
                var (code, bodyTag, detail, name) = await ProblemAsync(response, timeout.Token, ct);
                return new HomePortAnswer(status, code, null, etag ?? bodyTag, retryAfter, null, Detail: detail, Name: name);
            }

            if (status == HttpStatusCode.NoContent || response.Content.Headers.ContentLength == 0)
            {
                return new HomePortAnswer(status, null, null, etag, retryAfter, null, replayed);
            }

            await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
            using var buffer = new MemoryStream();
            if (!await CopyLimitedAsync(stream, buffer, MaxResponseBytes, timeout.Token))
            {
                return new HomePortAnswer(status, null, null, etag, retryAfter, "HomePort's answer was too large to read.");
            }

            if (buffer.Length == 0)
            {
                return new HomePortAnswer(status, null, null, etag, retryAfter, null, replayed);
            }

            buffer.Position = 0;
            using var document = await JsonDocument.ParseAsync(buffer, default, timeout.Token);
            return new HomePortAnswer(status, null, document.RootElement.Clone(), etag, retryAfter, null, replayed);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new HomePortAnswer(null, null, null, null, null, $"HomePort didn't answer within {limit.TotalSeconds:0.#} seconds.");
        }
        catch (HttpRequestException e)
        {
            return new HomePortAnswer(null, null, null, null, null, TransportProblem(e.HttpRequestError));
        }
        catch (IOException)
        {
            return new HomePortAnswer(null, null, null, null, null, "The connection to HomePort broke while reading its answer.");
        }
        catch (JsonException)
        {
            return new HomePortAnswer(HttpStatusCode.OK, null, null, null, null, "HomePort's answer wasn't JSON.");
        }
    }

    internal static readonly JsonSerializerOptions CertificateJson = new(JsonSerializerDefaults.Web);

    /// <summary>
    /// The problem's <c>code</c>, as <see cref="ProblemCodeAsync"/> reads it, with the <c>etag</c> a 412 carries or the
    /// words and <c>name</c> a 409 does.
    /// </summary>
    private static async Task<(string? Code, string? ETag, string? Detail, string? Name)> ProblemAsync(
        HttpResponseMessage response, CancellationToken ct, CancellationToken callerToken)
    {
        if (response.StatusCode is not (HttpStatusCode.PreconditionFailed or HttpStatusCode.Conflict))
        {
            return (await ProblemCodeAsync(response, ct, callerToken), null, null, null);
        }

        // The body is read once for both.
        string? code;
        try
        {
            await response.Content.LoadIntoBufferAsync(MaxProblemBytes, ct);
        }
        catch (Exception e) when (e is HttpRequestException or IOException)
        {
            // Too large or cut off: it's still this status, with nothing more to go by.
            return (null, null, null, null);
        }

        code = await ProblemCodeAsync(response, ct, callerToken);
        try
        {
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (code, null, null, null);
            }

            string? Text(string name) => document.RootElement.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;

            if (response.StatusCode == HttpStatusCode.PreconditionFailed)
            {
                // A quoted string HomePort made, checked for shape.
                var tag = Text("etag");
                return (code, tag is { Length: > 0 and <= 200 } && tag.All(c => c is > ' ' and < (char)127) ? tag : null, null, null);
            }

            return (code, null, Line(Text("detail")) ?? Line(Text("title")), PublicName(Text("name")));
        }
        catch (Exception e) when (e is JsonException or HttpRequestException or IOException or InvalidOperationException)
        {
            return (code, null, null, null);
        }
    }

    // The address a last-one rule protects: a plain DNS name (punycode), or nothing.
    private static string? PublicName(string? text)
    {
        var name = SigningRequests.Normalize(text ?? "");
        return WirePipeline.IsHostName(name) ? name : null;
    }

    // Another machine's words, shown to people: one plain line, not too long.
    private static string? Line(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var line = new string([.. text.Select(c => char.IsControl(c) ? ' ' : c)]).Trim();
        return line.Length > 500 ? line[..500] : line;
    }

    internal static string Path(string format, params string[] parts) =>
        string.Format(CultureInfo.InvariantCulture, format, [.. parts.Select(Uri.EscapeDataString)]);
}
