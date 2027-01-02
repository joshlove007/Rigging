using System.Buffers;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using Rigging.Agent.Inventory;

namespace Rigging.Agent.Docker;

/// <summary>An image as the host has it: its id and the registry digests it's known by (<c>repo@sha256:…</c>).</summary>
internal sealed record LocalImage(string Id, IReadOnlyList<string> RepoDigests);

/// <summary>What updating an app asks Docker, beyond the inventory's reads.</summary>
internal interface IUpdateDocker
{
    /// <summary>The Engine API version the daemon speaks (<c>1.47</c>), or null when it didn't say.</summary>
    Task<Version?> ApiVersionAsync(CancellationToken ct);

    /// <summary>The id of the image a container was made from, or null when there's no such container.</summary>
    Task<string?> ContainerImageIdAsync(string containerId, CancellationToken ct);

    /// <summary>An image by id or by <c>repository@sha256:…</c>, or null when the host doesn't have it.</summary>
    Task<LocalImage?> ImageAsync(string idOrReference, CancellationToken ct);

    /// <summary>Pulls exactly one digest of a repository. There's no way to ask for a tag, or to import from a URL.</summary>
    Task<WriteAnswer> PullAsync(string repository, string digest, RegistryLogin? login, CancellationToken ct);
}

/// <summary>
/// The reads and the one pull updating needs (docs/design-host-control.md A.1). The pull's query is built here from a
/// repository and a digest only: <c>POST /images/create</c> can also import from a URL, which the socket proxy, checking
/// paths only, couldn't stop.
/// </summary>
internal sealed class DockerUpdateClient : IUpdateDocker, IDisposable
{
    public const string PullPath = "/images/create";

    /// <summary>The most of a pull's progress read; a pull that says more is taken as failed.</summary>
    private const long MaxProgress = 64 * 1024 * 1024;

    private const int MaxLine = 1024 * 1024;

    private static readonly TimeSpan PullTimeout = TimeSpan.FromMinutes(30);

    private readonly DockerClient _reads;
    private readonly HttpClient _http;
    private string? _apiPrefix;

    internal DockerUpdateClient(DockerClient reads, HttpMessageHandler writes)
    {
        _reads = reads;
        _http = new HttpClient(writes) { BaseAddress = new Uri("http://docker/"), Timeout = Timeout.InfiniteTimeSpan };
    }

    public static DockerUpdateClient FromEnvironment()
    {
        var endpoint = DockerEndpoint.Parse(Environment.GetEnvironmentVariable("DOCKER_HOST"));
        return new DockerUpdateClient(DockerClient.FromEnvironment(), new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(30),
            ConnectCallback = endpoint.IsPipe
                ? (_, ct) => DockerSockets.ConnectPipeAsync(endpoint.Address, ct)
                : (_, ct) => DockerSockets.ConnectUnixAsync(endpoint.Address, ct),
        });
    }

    public async Task<Version?> ApiVersionAsync(CancellationToken ct)
    {
        var version = await _reads.GetJsonAsync("/version", DockerJson.Default.DockerVersionInfo, ct);
        return Version.TryParse(version?.ApiVersion, out var parsed) ? parsed : null;
    }

    public async Task<string?> ContainerImageIdAsync(string containerId, CancellationToken ct)
    {
        var container = await _reads.GetJsonAsync($"/containers/{Uri.EscapeDataString(containerId)}/json", DockerJson.Default.DockerContainer, ct);
        return container?.Image;
    }

    public async Task<LocalImage?> ImageAsync(string idOrReference, CancellationToken ct)
    {
        // Docker takes a name with its slashes as they are; anything else a reference can't hold is escaped.
        var name = string.Join('/', idOrReference.Split('/').Select(s => Uri.EscapeDataString(s)
            .Replace("%3A", ":", StringComparison.Ordinal).Replace("%40", "@", StringComparison.Ordinal)));
        var image = await _reads.GetJsonAsync($"/images/{name}/json", DockerJson.Default.DockerImage, ct);
        return image?.Id is { Length: > 0 } id ? new LocalImage(id, image.RepoDigests ?? []) : null;
    }

    public async Task<WriteAnswer> PullAsync(string repository, string digest, RegistryLogin? login, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(repository);
        if (!IsDigest(digest) || repository.Length == 0 || repository.Contains('@', StringComparison.Ordinal))
        {
            throw new ArgumentException("A pull names a repository and one sha256 digest.", nameof(digest));
        }

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(PullTimeout);
        try
        {
            if (_apiPrefix is null)
            {
                using var ping = await _http.GetAsync(new Uri("_ping", UriKind.Relative), HttpCompletionOption.ResponseHeadersRead, limit.Token);
                if (!ping.IsSuccessStatusCode)
                {
                    return new(WriteOutcome.Failed, "Docker didn't answer /_ping.");
                }

                _apiPrefix = DockerClient.ApiPrefix(ping.Headers.TryGetValues("Api-Version", out var values) ? values.FirstOrDefault() : null);
            }

            var path = $"{_apiPrefix}{PullPath}?fromImage={Uri.EscapeDataString(repository)}&tag={Uri.EscapeDataString(digest)}";
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(path, UriKind.Relative));
            if (login is not null)
            {
                var server = RegistryImage.Parse(repository)?.Host;
                var json = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, string?>
                {
                    ["username"] = login.User,
                    ["password"] = login.Password,
                    ["serveraddress"] = server == "registry-1.docker.io" ? "https://index.docker.io/v1/" : server,
                });
                request.Headers.Add("X-Registry-Auth", Convert.ToBase64String(json).Replace('+', '-').Replace('/', '_'));
            }

            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit.Token);
            if (!response.IsSuccessStatusCode)
            {
                return response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.MethodNotAllowed
                    ? new(WriteOutcome.Blocked)
                    : new(WriteOutcome.Failed, string.Create(CultureInfo.InvariantCulture, $"Docker answered {(int)response.StatusCode}."));
            }

            // The answer is a line of JSON per step; a failure part way is a line with "error", not a status.
            await using var stream = await response.Content.ReadAsStreamAsync(limit.Token);
            using var text = new StreamReader(stream, Encoding.UTF8);
            // Read in pieces, so a line that never ends is refused before it's all in memory.
            var chunk = new char[16 * 1024];
            var line = new StringBuilder();
            long read = 0;
            int got;
            while ((got = await text.ReadAsync(chunk.AsMemory(), limit.Token)) > 0)
            {
                read += got;
                for (var i = 0; i < got; i++)
                {
                    if (chunk[i] != '\n')
                    {
                        line.Append(chunk[i]);
                        continue;
                    }

                    if (PullError(line.ToString()) is { } why)
                    {
                        return new(WriteOutcome.Failed, why);
                    }

                    line.Clear();
                }

                if (read > MaxProgress || line.Length > MaxLine)
                {
                    return new(WriteOutcome.Failed, "The pull said too much.");
                }
            }

            return PullError(line.ToString()) is { } last ? new(WriteOutcome.Failed, last) : new(WriteOutcome.Done);
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or InvalidOperationException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return new(WriteOutcome.Failed, e.Message);
        }
    }

    private static string? PullError(string line)
    {
        if (!line.Contains("\"error", StringComparison.Ordinal))
        {
            return null;
        }

        using var step = JsonDocument.Parse(line);
        return step.RootElement.TryGetProperty("error", out var error) ? error.GetString() ?? "The pull failed." : null;
    }

    private static readonly SearchValues<char> Hex = SearchValues.Create("0123456789abcdef");

    public static bool IsDigest(string? value) =>
        value is { Length: 71 } && value.StartsWith("sha256:", StringComparison.Ordinal) && !value.AsSpan(7).ContainsAnyExcept(Hex);

    public void Dispose()
    {
        _reads.Dispose();
        _http.Dispose();
    }
}
