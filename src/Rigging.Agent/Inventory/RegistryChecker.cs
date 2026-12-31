using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Contracts;

namespace Rigging.Agent.Inventory;

/// <summary>An image reference split for a registry: <c>registry-1.docker.io</c>, <c>library/nginx</c>, <c>latest</c>.</summary>
internal sealed partial record RegistryImage(string Host, string Repository, string Tag)
{
    /// <summary>The parts of <paramref name="reference"/>, or null when it's pinned to a digest or isn't a valid name.</summary>
    public static RegistryImage? Parse(string reference)
    {
        if (reference.Contains('@', StringComparison.Ordinal) || reference.Length > 512)
        {
            return null;
        }

        var name = reference;
        var tag = "latest";
        var lastSlash = name.LastIndexOf('/');
        var colon = name.LastIndexOf(':');
        if (colon > lastSlash)
        {
            tag = name[(colon + 1)..];
            name = name[..colon];
        }

        var firstSlash = name.IndexOf('/', StringComparison.Ordinal);
        var first = firstSlash > 0 ? name[..firstSlash] : "";
        var hasRegistry = first.Contains('.', StringComparison.Ordinal) || first.Contains(':', StringComparison.Ordinal) || first == "localhost";
        var host = hasRegistry ? first.ToLowerInvariant() : "docker.io";
        var repository = hasRegistry ? name[(firstSlash + 1)..] : name;
        if (host is "docker.io" or "index.docker.io" or "registry-1.docker.io")
        {
            host = "registry-1.docker.io";
            if (!repository.Contains('/', StringComparison.Ordinal))
            {
                repository = "library/" + repository;
            }
        }

        return HostName().IsMatch(host) && Repo().IsMatch(repository) && Tags().IsMatch(tag) ? new(host, repository, tag) : null;
    }

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?\z")]
    private static partial Regex HostName();

    [GeneratedRegex(@"^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*\z")]
    private static partial Regex Repo();

    [GeneratedRegex(@"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\z")]
    private static partial Regex Tags();
}

/// <summary>
/// Asks registries which digest an image's tag points at now (FEAT-003), to compare with the digest the host has.
/// Read only and anonymous: a manifest <c>HEAD</c> over HTTPS, after an anonymous pull token where the registry wants
/// one. Docker Hub doesn't count either against its pull limit. Each image is asked at most every six hours (ten
/// minutes when someone asks to check now), one at a time, and a registry that answers 429 isn't asked again until it
/// says (an hour if it doesn't, a day at most). No credentials are ever sent.
/// </summary>
internal sealed partial class RegistryChecker(HttpMessageHandler handler, TimeProvider time) : IDisposable
{
    public static readonly TimeSpan Fresh = TimeSpan.FromHours(6);
    public static readonly TimeSpan ForcedFresh = TimeSpan.FromMinutes(10);
    public const int MaxImages = 100;

    // Index and manifest types, so a multi-platform tag answers with the index digest, which is what Docker keeps.
    private static readonly string[] Accepts =
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ];

    private const int MaxTokenBytes = 64 * 1024;

    private readonly HttpClient _http = new(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(15) };
    private readonly Dictionary<string, ImageUpdate> _cache = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _waitUntil = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _one = new(1, 1);

    public static HttpMessageHandler CreateHandler() => new SocketsHttpHandler { AllowAutoRedirect = false };

    /// <summary>Checks <paramref name="images"/> (the host's own), each once, at most <see cref="MaxImages"/>.</summary>
    public async Task<ImageUpdateReport> CheckAsync(IEnumerable<ImageInfo> images, bool force, CancellationToken ct)
    {
        await _one.WaitAsync(ct);
        try
        {
            var now = time.GetUtcNow();
            var results = new List<ImageUpdate>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var image in images.DistinctBy(i => (i.Reference, i.Digest)).Take(MaxImages))
            {
                var key = image.Reference + "|" + image.Digest;
                seen.Add(key);
                if (_cache.TryGetValue(key, out var cached) && now - cached.CheckedAt < (force ? ForcedFresh : Fresh))
                {
                    results.Add(cached);
                    continue;
                }

                var result = await CheckOneAsync(image, ct);
                if (result.State is not (ImageUpdateStates.Limited or ImageUpdateStates.Unreachable))
                {
                    _cache[key] = result;
                }

                results.Add(result);
            }

            foreach (var gone in _cache.Keys.Where(k => !seen.Contains(k)).ToList())
            {
                _cache.Remove(gone);
            }

            return new ImageUpdateReport(now, results);
        }
        finally
        {
            _one.Release();
        }
    }

    private async Task<ImageUpdate> CheckOneAsync(ImageInfo image, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        ImageUpdate Result(string state, string message, string? remote = null) =>
            new(image.Reference, image.Digest, remote, state, message, now);

        if (ImageDigests.FromReference(image.Reference) is not null)
        {
            return Result(ImageUpdateStates.Pinned, "Pinned to a digest, so it only changes when you change it.");
        }

        if (RegistryImage.Parse(image.Reference) is not { } target)
        {
            return Result(ImageUpdateStates.Unknown, "Rigging can't read this image's name.");
        }

        if (image.Digest is null)
        {
            return Result(ImageUpdateStates.Unknown, "There's no registry digest to compare: it was built on this host or never pulled.");
        }

        if (_waitUntil.TryGetValue(target.Host, out var until) && until > now)
        {
            return Result(ImageUpdateStates.Limited, $"{target.Host} asked Rigging to slow down, so it isn't asked again until "
                + $"{until.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC.");
        }

        try
        {
            using var answer = await ManifestAsync(target, ct);
            switch (answer.StatusCode)
            {
                case HttpStatusCode.TooManyRequests:
                    var wait = answer.Headers.RetryAfter is { } retry
                        ? retry.Delta ?? (retry.Date is { } date ? date - now : null)
                        : null;
                    _waitUntil[target.Host] = now + Clamp(wait ?? TimeSpan.FromHours(1));
                    return Result(ImageUpdateStates.Limited, $"{target.Host} asked Rigging to slow down; it'll check again later.");
                case HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden:
                    return Result(ImageUpdateStates.SignIn, "The registry wants a sign-in to read this image, and Rigging checks without one.");
                case HttpStatusCode.NotFound:
                    return Result(ImageUpdateStates.Unknown, "The registry doesn't have this tag any more.");
                case HttpStatusCode.OK:
                    var remote = answer.Headers.TryGetValues("Docker-Content-Digest", out var values) ? values.FirstOrDefault()?.Trim() : null;
                    if (remote is null || !Digest().IsMatch(remote))
                    {
                        return Result(ImageUpdateStates.Unknown, "The registry didn't say which digest the tag points at.");
                    }

                    return string.Equals(remote, image.Digest, StringComparison.Ordinal)
                        ? Result(ImageUpdateStates.Current, "Up to date with its tag.", remote)
                        : Result(ImageUpdateStates.Available, $"The registry has a newer image for :{target.Tag}.", remote);
                default:
                    return Result(ImageUpdateStates.Unreachable, $"The registry answered {(int)answer.StatusCode}.");
            }
        }
        catch (Exception exception) when (exception is HttpRequestException or JsonException
            || (exception is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return Result(ImageUpdateStates.Unreachable, $"Rigging couldn't reach {target.Host}.");
        }
    }

    private static TimeSpan Clamp(TimeSpan wait) =>
        wait < TimeSpan.FromMinutes(1) ? TimeSpan.FromMinutes(1) : wait > TimeSpan.FromDays(1) ? TimeSpan.FromDays(1) : wait;

    // HEAD the manifest; on a Bearer challenge, fetch an anonymous pull token for this one repository and try again.
    private async Task<HttpResponseMessage> ManifestAsync(RegistryImage target, CancellationToken ct)
    {
        var url = new Uri($"https://{target.Host}/v2/{target.Repository}/manifests/{target.Tag}");
        var first = await HeadAsync(url, null, ct);
        if (first.StatusCode != HttpStatusCode.Unauthorized || Challenge(first) is not { } challenge)
        {
            return first;
        }

        var token = await TokenAsync(challenge, target, ct);
        if (token is null)
        {
            return first;
        }

        first.Dispose();
        return await HeadAsync(url, token, ct);
    }

    private async Task<HttpResponseMessage> HeadAsync(Uri url, string? token, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Head, url);
        foreach (var type in Accepts)
        {
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(type));
        }

        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
    }

    /// <summary>The Bearer challenge's realm (HTTPS only) and service, or null.</summary>
    internal static (Uri Realm, string? Service)? Challenge(HttpResponseMessage response)
    {
        var bearer = response.Headers.WwwAuthenticate.FirstOrDefault(h => string.Equals(h.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase));
        if (bearer?.Parameter is not { } parameter)
        {
            return null;
        }

        var values = Parameters().Matches(parameter).ToDictionary(m => m.Groups[1].Value.ToLowerInvariant(), m => m.Groups[2].Value);
        return values.TryGetValue("realm", out var realm) && Uri.TryCreate(realm, UriKind.Absolute, out var uri)
            && uri.Scheme == Uri.UriSchemeHttps && string.IsNullOrEmpty(uri.UserInfo)
            ? (uri, values.GetValueOrDefault("service"))
            : null;
    }

    private async Task<string?> TokenAsync((Uri Realm, string? Service) challenge, RegistryImage target, CancellationToken ct)
    {
        var query = $"scope={Uri.EscapeDataString($"repository:{target.Repository}:pull")}"
            + (challenge.Service is { Length: > 0 } service ? $"&service={Uri.EscapeDataString(service)}" : "");
        var url = new UriBuilder(challenge.Realm) { Query = string.IsNullOrEmpty(challenge.Realm.Query) ? query : challenge.Realm.Query.TrimStart('?') + "&" + query }.Uri;
        using var response = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength > MaxTokenBytes)
        {
            return null;
        }

        await using var body = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[MaxTokenBytes + 1];
        var read = 0;
        while (read < buffer.Length && await body.ReadAsync(buffer.AsMemory(read), ct) is var n and > 0)
        {
            read += n;
        }

        if (read > MaxTokenBytes)
        {
            return null;
        }

        using var json = JsonDocument.Parse(buffer.AsMemory(0, read));
        var token = json.RootElement.ValueKind == JsonValueKind.Object
            && (json.RootElement.TryGetProperty("token", out var t) || json.RootElement.TryGetProperty("access_token", out t))
            && t.ValueKind == JsonValueKind.String ? t.GetString() : null;
        return token is { Length: > 0 and <= 16 * 1024 } && !token.Any(char.IsControl) ? token : null;
    }

    public void Dispose()
    {
        _http.Dispose();
        _one.Dispose();
    }

    [GeneratedRegex(@"(\w+)=""([^""]*)""")]
    private static partial Regex Parameters();

    [GeneratedRegex(@"^sha256:[0-9a-f]{64}\z")]
    private static partial Regex Digest();
}
