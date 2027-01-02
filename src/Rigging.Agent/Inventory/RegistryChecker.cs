using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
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
        if (reference.Contains('@', StringComparison.Ordinal) || reference.Length > 512 || RegistryChecker.IsImageId(reference))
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

/// <summary>A sign-in saved for one registry. Its password is only sent to that registry and its token service.</summary>
internal sealed record RegistryLogin(string User, string Password)
{
    public override string ToString() => nameof(RegistryLogin);
}

/// <summary>
/// Asks registries which digest an image's tag points at now (FEAT-003), to compare with the digest the host has.
/// Read only: a manifest <c>HEAD</c> over HTTPS, after a pull token where the registry wants one. Docker Hub doesn't
/// count either against its pull limit. Each image is asked at most every six hours (ten minutes when someone asks to
/// check now), one at a time, and a registry that answers 429 isn't asked again until it says (an hour if it doesn't,
/// a day at most). It asks anonymously, except where <paramref name="logins"/> has a sign-in for the registry the image
/// names: that's sent only after the registry asks, only over HTTPS, and only to that registry or its token service.
/// </summary>
internal sealed partial class RegistryChecker(HttpMessageHandler handler, TimeProvider time, Func<string, RegistryLogin?>? logins = null) : IDisposable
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

    /// <summary>Docker Hub's name in <see cref="RegistryImage.Host"/>.</summary>
    internal const string DockerHub = "registry-1.docker.io";

    // Registries whose token service is on another host. Everywhere else a password goes to the registry's own host only.
    private static readonly Dictionary<string, string> TokenHosts = new(StringComparer.Ordinal)
    {
        [DockerHub] = "auth.docker.io",
        ["registry.gitlab.com"] = "gitlab.com",
    };

    /// <summary>What happened to the saved sign-in while asking for one image.</summary>
    private enum LoginUse { None, Sent, Refused, Elsewhere }

    private sealed record Manifest(HttpResponseMessage Response, LoginUse Login, string? TokenHost = null);

    /// <summary>One run stops asking after this long; what's left says it wasn't checked this time.</summary>
    public static readonly TimeSpan RunLimit = TimeSpan.FromMinutes(2);

    internal TimeSpan Limit { get; init; } = RunLimit;

    private readonly HttpClient _http = new(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(15) };
    private readonly Dictionary<string, ImageUpdate> _cache = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _waitUntil = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _one = new(1, 1);

    public static HttpMessageHandler CreateHandler() => RegistryHttp.CreateHandler();

    /// <summary>A bare image id (<c>sha256:...</c>): made from no name, so no registry to ask.</summary>
    internal static bool IsImageId(string reference) =>
        reference.StartsWith("sha256:", StringComparison.Ordinal) && !reference.Contains('/', StringComparison.Ordinal);

    /// <summary>Checks <paramref name="images"/> (the host's own), each once, at most <see cref="MaxImages"/>.</summary>
    public async Task<ImageUpdateReport> CheckAsync(IEnumerable<ImageInfo> images, bool force, CancellationToken ct)
    {
        await _one.WaitAsync(ct);
        using var limit = new CancellationTokenSource(Limit);
        using var run = CancellationTokenSource.CreateLinkedTokenSource(ct, limit.Token);
        try
        {
            var now = time.GetUtcNow();
            // Registries that couldn't be reached this run aren't asked again until the next one.
            var unreachable = new HashSet<string>(StringComparer.Ordinal);
            // A sign-in a registry refused isn't tried again this run, so a wrong password doesn't lock an account.
            var refused = new HashSet<string>(StringComparer.Ordinal);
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

                ImageUpdate result;
                if (run.IsCancellationRequested)
                {
                    ct.ThrowIfCancellationRequested();
                    result = new(image.Reference, image.Digest, null, ImageUpdateStates.Unreachable,
                        "Not checked this time: the check ran out of time. It's tried again on the next one.", now);
                }
                else
                {
                    result = await CheckOneAsync(image, unreachable, refused, run.Token, ct);
                }

                // Nor is "wants a sign-in": one saved in Settings then counts on the very next check.
                if (result.State is not (ImageUpdateStates.Limited or ImageUpdateStates.Unreachable or ImageUpdateStates.SignIn))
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

    /// <summary>
    /// One image, for an update: asked again unless the last answer is under ten minutes old. Unlike
    /// <see cref="CheckAsync"/> it forgets nothing about the others.
    /// </summary>
    public async Task<ImageUpdate> LookAsync(ImageInfo image, CancellationToken ct)
    {
        await _one.WaitAsync(ct);
        try
        {
            var key = image.Reference + "|" + image.Digest;
            if (_cache.TryGetValue(key, out var cached) && time.GetUtcNow() - cached.CheckedAt < ForcedFresh)
            {
                return cached;
            }

            using var limit = new CancellationTokenSource(Limit);
            using var run = CancellationTokenSource.CreateLinkedTokenSource(ct, limit.Token);
            var result = await CheckOneAsync(image, new(StringComparer.Ordinal), new(StringComparer.Ordinal), run.Token, ct);
            if (result.State is not (ImageUpdateStates.Limited or ImageUpdateStates.Unreachable or ImageUpdateStates.SignIn))
            {
                _cache[key] = result;
            }

            return result;
        }
        finally
        {
            _one.Release();
        }
    }

    private async Task<ImageUpdate> CheckOneAsync(
        ImageInfo image, HashSet<string> unreachable, HashSet<string> refused, CancellationToken ct, CancellationToken caller)
    {
        var now = time.GetUtcNow();
        ImageUpdate Result(string state, string message, string? remote = null) =>
            new(image.Reference, image.Digest, remote, state, message, now);

        if (ImageDigests.FromReference(image.Reference) is not null)
        {
            return Result(ImageUpdateStates.Pinned, "Pinned to a digest, so it only changes when you change it.");
        }

        if (IsImageId(image.Reference))
        {
            return Result(ImageUpdateStates.Unknown, "Made from an image id, not a name, so there's no registry to ask.");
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

        if (unreachable.Contains(target.Host))
        {
            return Result(ImageUpdateStates.Unreachable, $"Rigging couldn't reach {target.Host}.");
        }

        try
        {
            var manifest = await ManifestAsync(target, refused, ct);
            using var answer = manifest.Response;
            switch (answer.StatusCode)
            {
                case HttpStatusCode.TooManyRequests:
                    var wait = answer.Headers.RetryAfter is { } retry
                        ? retry.Delta ?? (retry.Date is { } date ? date - now : null)
                        : null;
                    _waitUntil[target.Host] = now + Clamp(wait ?? TimeSpan.FromHours(1));
                    return Result(ImageUpdateStates.Limited, $"{target.Host} asked Rigging to slow down; it'll check again later.");
                case HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden:
                    var name = target.Host == DockerHub ? "Docker Hub" : target.Host;
                    return Result(ImageUpdateStates.SignIn, manifest.Login switch
                    {
                        LoginUse.Refused => $"{name} didn't accept the saved sign-in. Check it under Settings > Image registries.",
                        LoginUse.Sent => $"The saved sign-in for {name} can't read this image. Check it under Settings > Image registries.",
                        LoginUse.Elsewhere => $"{name} wants its sign-in sent to {manifest.TokenHost}, so Rigging didn't send the password.",
                        _ => "The registry wants a sign-in to read this image. Add it under Settings > Image registries.",
                    });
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
        catch (Exception exception) when (RegistryHttp.IsRefused(exception))
        {
            return Result(ImageUpdateStates.SignIn,
                "The registry sent Rigging to a local or private address for its token, so Rigging didn't go there.");
        }
        catch (Exception exception) when (exception is HttpRequestException or JsonException
            || (exception is OperationCanceledException && !caller.IsCancellationRequested))
        {
            unreachable.Add(target.Host);
            return Result(ImageUpdateStates.Unreachable, $"Rigging couldn't reach {target.Host}.");
        }
    }

    private static TimeSpan Clamp(TimeSpan wait) =>
        wait < TimeSpan.FromMinutes(1) ? TimeSpan.FromMinutes(1) : wait > TimeSpan.FromDays(1) ? TimeSpan.FromDays(1) : wait;

    // HEAD the manifest; on a Bearer challenge, fetch a pull token for this one repository and try again. The saved
    // sign-in is only used once the registry has asked.
    private async Task<Manifest> ManifestAsync(RegistryImage target, HashSet<string> refused, CancellationToken ct)
    {
        var url = new Uri($"https://{target.Host}/v2/{target.Repository}/manifests/{target.Tag}");
        var first = await HeadAsync(url, null, ct);
        if (first.StatusCode != HttpStatusCode.Unauthorized)
        {
            return new(first, LoginUse.None);
        }

        var saved = logins?.Invoke(target.Host);
        var login = refused.Contains(target.Host) ? null : saved;
        var use = saved is not null && login is null ? LoginUse.Refused : LoginUse.None;
        if (Challenge(first) is not { } challenge)
        {
            // A registry behind plain Basic sign-in (registry:2 with htpasswd) takes it on the request itself.
            if (login is null || !first.Headers.WwwAuthenticate.Any(h => string.Equals(h.Scheme, "Basic", StringComparison.OrdinalIgnoreCase)))
            {
                return new(first, use);
            }

            first.Dispose();
            var signedIn = await HeadAsync(url, Basic(login), ct);
            if (signedIn.StatusCode == HttpStatusCode.Unauthorized)
            {
                refused.Add(target.Host);
                return new(signedIn, LoginUse.Refused);
            }

            return new(signedIn, LoginUse.Sent);
        }

        var scope = $"repository:{target.Repository}:pull";
        if (login is not null && !MaySignInAt(target.Host, challenge.Realm))
        {
            (login, use) = (null, LoginUse.Elsewhere);
        }

        string? token = null;
        if (login is not null)
        {
            var (status, signed) = await TokenAsync(challenge, target.Host, scope, login, ct);
            token = signed;
            // 401 is the password; 403 may only be this one repository, so other images still get it.
            if (status == HttpStatusCode.Unauthorized)
            {
                refused.Add(target.Host);
                use = LoginUse.Refused;
            }
            else
            {
                use = token is not null || status == HttpStatusCode.Forbidden ? LoginUse.Sent : use;
            }
        }

        // Without a sign-in, or when it didn't get a token: a public image can still be read anonymously.
        token ??= (await TokenAsync(challenge, target.Host, scope, null, ct)).Token;
        if (token is null)
        {
            return new(first, use, challenge.Realm.IdnHost);
        }

        first.Dispose();
        return new(await HeadAsync(url, new AuthenticationHeaderValue("Bearer", token), ct), use, challenge.Realm.IdnHost);
    }

    /// <summary>Whether a saved password for <paramref name="registry"/> may go to the token address <paramref name="realm"/>.</summary>
    internal static bool MaySignInAt(string registry, Uri realm) =>
        realm.Scheme == Uri.UriSchemeHttps
        && (string.Equals(realm.IdnHost, new Uri("https://" + registry).IdnHost, StringComparison.OrdinalIgnoreCase)
            || (TokenHosts.TryGetValue(registry, out var other) && realm.IsDefaultPort
                && string.Equals(realm.IdnHost, other, StringComparison.OrdinalIgnoreCase)));

    /// <summary>
    /// Tries a sign-in against <paramref name="registry"/> (as <see cref="RegistryImage.Host"/> names it) without reading
    /// any image, for the connection's Test button.
    /// </summary>
    public async Task<(bool Ok, string Message)> SignInAsync(string registry, RegistryLogin login, CancellationToken ct)
    {
        var name = registry == DockerHub ? "Docker Hub" : registry;
        var url = new Uri($"https://{registry}/v2/");
        var refusedSignIn = (false, $"{name} didn't accept that user name and password.");
        try
        {
            using var first = await HeadAsync(url, null, ct, HttpMethod.Get);
            if (first.StatusCode == HttpStatusCode.OK)
            {
                return (true, $"{name} answered without asking for a sign-in, so the password wasn't sent.");
            }

            if (first.StatusCode == HttpStatusCode.Unauthorized && Challenge(first) is { } challenge)
            {
                if (!MaySignInAt(registry, challenge.Realm))
                {
                    return (false, $"{name} wants its sign-in sent to {challenge.Realm.IdnHost}, so Rigging didn't send the password.");
                }

                var (status, token) = await TokenAsync(challenge, registry, null, login, ct);
                return token is not null ? (true, $"Signed in to {name}.")
                    : status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden ? refusedSignIn
                    : (false, $"{name}'s sign-in answered {(int)status}.");
            }

            if (first.StatusCode == HttpStatusCode.Unauthorized
                && first.Headers.WwwAuthenticate.Any(h => string.Equals(h.Scheme, "Basic", StringComparison.OrdinalIgnoreCase)))
            {
                using var signedIn = await HeadAsync(url, Basic(login), ct, HttpMethod.Get);
                return signedIn.StatusCode == HttpStatusCode.OK ? (true, $"Signed in to {name}.")
                    : signedIn.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden ? refusedSignIn
                    : (false, $"{name} answered {(int)signedIn.StatusCode}.");
            }

            return (false, $"{name} answered {(int)first.StatusCode}, so it doesn't look like an image registry.");
        }
        catch (Exception exception) when (RegistryHttp.IsRefused(exception))
        {
            return (false, $"{name} sent Rigging to a local or private address for its token, so Rigging didn't go there.");
        }
        catch (Exception exception) when (exception is HttpRequestException or JsonException
            || (exception is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return (false, $"The agent couldn't reach {name} over HTTPS.");
        }
    }

    private static AuthenticationHeaderValue Basic(RegistryLogin login) =>
        new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{login.User}:{login.Password}")));

    private async Task<HttpResponseMessage> HeadAsync(Uri url, AuthenticationHeaderValue? authorization, CancellationToken ct, HttpMethod? method = null)
    {
        // To the registry the image names: the user's own choice, so it may be on the LAN.
        using var request = new HttpRequestMessage(method ?? HttpMethod.Head, url).AllowLocal(true);
        foreach (var type in Accepts)
        {
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(type));
        }

        request.Headers.Authorization = authorization;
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

    private async Task<(HttpStatusCode Status, string? Token)> TokenAsync(
        (Uri Realm, string? Service) challenge, string registry, string? scope, RegistryLogin? login, CancellationToken ct)
    {
        List<string> parts = [];
        if (scope is not null)
        {
            parts.Add($"scope={Uri.EscapeDataString(scope)}");
        }

        if (challenge.Service is { Length: > 0 } service)
        {
            parts.Add($"service={Uri.EscapeDataString(service)}");
        }

        if (challenge.Realm.Query.TrimStart('?') is { Length: > 0 } own)
        {
            parts.Insert(0, own);
        }

        var url = new UriBuilder(challenge.Realm) { Query = string.Join('&', parts) }.Uri;
        // A realm on another host must not be local or private (RegistryHttp): the registry chose it, not the user.
        var sameHost = string.Equals(url.IdnHost, new Uri("https://" + registry).IdnHost, StringComparison.OrdinalIgnoreCase);
        using var request = new HttpRequestMessage(HttpMethod.Get, url).AllowLocal(sameHost);
        request.Headers.Authorization = login is null ? null : Basic(login);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength > MaxTokenBytes)
        {
            return (response.StatusCode, null);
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
            return (response.StatusCode, null);
        }

        using var json = JsonDocument.Parse(buffer.AsMemory(0, read));
        var token = json.RootElement.ValueKind == JsonValueKind.Object
            && (json.RootElement.TryGetProperty("token", out var t) || json.RootElement.TryGetProperty("access_token", out t))
            && t.ValueKind == JsonValueKind.String ? t.GetString() : null;
        return (response.StatusCode, token is { Length: > 0 and <= 16 * 1024 } && !token.Any(char.IsControl) ? token : null);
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
