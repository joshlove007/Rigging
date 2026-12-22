using System.Globalization;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace Rigging.Agent.Docker;

/// <summary>
/// A read-only Docker Engine API client over the local socket or named pipe. It can only send GET requests: there's no
/// method parameter and no way to attach a body, so nothing can change Docker through it (docs/design.md §4.3).
/// </summary>
internal sealed class DockerClient : IDisposable
{
    /// <summary>The newest Engine API version this client was tested with. Newer daemons are spoken to at this one.</summary>
    public static readonly Version MaxApiVersion = new(1, 47);

    public static readonly TimeSpan DefaultRequestTimeout = TimeSpan.FromSeconds(30);

    /// <summary>The largest answer read from Docker; an inspect is a few kilobytes, a big container list a few hundred.</summary>
    public const int DefaultMaxBodyBytes = 16 * 1024 * 1024;

    private readonly HttpClient http;
    private readonly TimeSpan requestTimeout;
    private readonly int maxBodyBytes;
    private string? apiPrefix;

    internal DockerClient(HttpMessageHandler handler, string endpoint, TimeSpan? requestTimeout = null, int maxBodyBytes = DefaultMaxBodyBytes)
    {
        http = new HttpClient(handler) { BaseAddress = new Uri("http://docker/"), Timeout = Timeout.InfiniteTimeSpan };
        Endpoint = endpoint;
        this.requestTimeout = requestTimeout ?? DefaultRequestTimeout;
        this.maxBodyBytes = maxBodyBytes;
    }

    /// <summary>Where Docker is, for messages: <c>unix:///var/run/docker.sock</c> or <c>npipe:////./pipe/…</c>.</summary>
    public string Endpoint { get; }

    /// <summary>A client for <c>DOCKER_HOST</c>, or the platform's default socket or pipe when it isn't set.</summary>
    public static DockerClient FromEnvironment()
    {
        var endpoint = DockerEndpoint.Parse(Environment.GetEnvironmentVariable("DOCKER_HOST"));
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(30),
            ConnectCallback = endpoint.IsPipe
                ? (_, ct) => ConnectPipeAsync(endpoint.Address, ct)
                : (_, ct) => ConnectUnixAsync(endpoint.Address, ct),
        };
        return new DockerClient(handler, endpoint.ToString());
    }

    /// <summary>
    /// GETs <paramref name="path"/> (for example <c>/containers/json?all=1</c>) at the negotiated API version and
    /// parses the answer. Returns null when Docker answers 404. Names in the path must already be escaped.
    /// </summary>
    /// <exception cref="HttpRequestException">Docker can't be reached, or answered with an error.</exception>
    /// <exception cref="TimeoutException">The answer, body included, took longer than the request timeout.</exception>
    /// <exception cref="InvalidDataException">The answer is larger than the body limit.</exception>
    /// <exception cref="JsonException">The answer isn't the JSON expected.</exception>
    public async Task<T?> GetJsonAsync<T>(string path, JsonTypeInfo<T> type, CancellationToken ct) where T : class
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(type);
        if (!IsApiPath(path))
            throw new ArgumentException("The path must be an absolute API path.", nameof(path));

        apiPrefix ??= await NegotiateAsync(ct);
        var response = await GetAsync(apiPrefix + path, path, ct);
        if (response.Status == HttpStatusCode.NotFound)
            return null;
        if (!response.IsSuccess)
            throw new HttpRequestException($"Docker answered {(int)response.Status} to GET {path}.", null, response.Status);
        return JsonSerializer.Deserialize(response.Body, type);
    }

    public void Dispose() => http.Dispose();

    // The daemon tells us its API version in a header on /_ping; we use it, capped at the newest one we know.
    private async Task<string> NegotiateAsync(CancellationToken ct)
    {
        var response = await GetAsync("_ping", "/_ping", ct);
        if (!response.IsSuccess)
            throw new HttpRequestException($"Docker answered {(int)response.Status} to GET /_ping.", null, response.Status);

        var version = MaxApiVersion;
        if (Version.TryParse(response.ApiVersion, out var server) && server < MaxApiVersion)
            version = server;
        return string.Create(CultureInfo.InvariantCulture, $"v{version.Major}.{version.Minor}");
    }

    // An absolute path whose segments are all non-empty and none is a dot segment ("." or "..", escaped or not).
    // Names such as "media..old" are fine: only a whole segment of dots would change which resource is asked for.
    private static bool IsApiPath(string path)
    {
        if (!path.StartsWith('/'))
            return false;
        var segments = path.Split('?', 2)[0].Split('/')[1..];
        return segments.All(s => s.Length > 0 && !s.Contains('\\', StringComparison.Ordinal)
            && !s.Contains('#', StringComparison.Ordinal) && Uri.UnescapeDataString(s) is not ("." or ".."));
    }

    // The only place a request is made. Always GET, never a body. The timeout covers the whole exchange, body
    // included, and the body is read only up to the limit.
    private async Task<DockerResponse> GetAsync(string relativeUri, string path, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(requestTimeout);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(relativeUri, UriKind.Relative));
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            var apiVersion = response.Headers.TryGetValues("Api-Version", out var values) ? values.FirstOrDefault() : null;
            if (!response.IsSuccessStatusCode)
                return new DockerResponse(response.StatusCode, apiVersion, []);
            if (response.Content.Headers.ContentLength > maxBodyBytes)
                throw TooLarge(path);

            return new DockerResponse(response.StatusCode, apiVersion, await ReadBodyAsync(response, path, timeout.Token));
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException(string.Create(CultureInfo.InvariantCulture,
                $"Docker didn't answer GET {path} within {requestTimeout.TotalSeconds:0.#} seconds."));
        }
    }

    // Reads at most maxBodyBytes. A connection dropped mid-body is a connection failure (no status code), so it ends
    // the whole operation like an unreachable daemon rather than counting against one item.
    private async Task<byte[]> ReadBodyAsync(HttpResponseMessage response, string path, CancellationToken ct)
    {
        try
        {
            await using var stream = await response.Content.ReadAsStreamAsync(ct);
            using var body = new MemoryStream();
            var chunk = new byte[64 * 1024];
            int read;
            while ((read = await stream.ReadAsync(chunk, ct)) > 0)
            {
                if (body.Length + read > maxBodyBytes)
                    throw TooLarge(path);
                body.Write(chunk, 0, read);
            }

            return body.ToArray();
        }
        catch (IOException e)
        {
            throw new HttpRequestException(HttpRequestError.ResponseEnded, $"Docker's answer to GET {path} ended early.", e);
        }
    }

    private InvalidDataException TooLarge(string path) =>
        new(string.Create(CultureInfo.InvariantCulture, $"Docker's answer to GET {path} is larger than {maxBodyBytes} bytes."));

    private sealed record DockerResponse(HttpStatusCode Status, string? ApiVersion, byte[] Body)
    {
        public bool IsSuccess => (int)Status is >= 200 and <= 299;
    }

    private static async ValueTask<Stream> ConnectUnixAsync(string path, CancellationToken ct)
    {
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static async ValueTask<Stream> ConnectPipeAsync(string pipeName, CancellationToken ct)
    {
        var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            await pipe.ConnectAsync(5000, ct);
            return pipe;
        }
        catch
        {
            await pipe.DisposeAsync();
            throw;
        }
    }
}

/// <summary>Where the Docker daemon listens: a Unix socket path, or a Windows named pipe name.</summary>
internal sealed record DockerEndpoint(bool IsPipe, string Address)
{
    /// <summary>
    /// Reads <c>DOCKER_HOST</c>. Only local endpoints are supported: <c>unix://</c> and <c>npipe://</c>. Without a
    /// value it's <c>/var/run/docker.sock</c>, or the <c>docker_engine</c> pipe on Windows.
    /// </summary>
    public static DockerEndpoint Parse(string? dockerHost)
    {
        if (string.IsNullOrWhiteSpace(dockerHost))
            return OperatingSystem.IsWindows() ? new(true, "docker_engine") : new(false, "/var/run/docker.sock");

        const string unixPrefix = "unix://";
        if (dockerHost.StartsWith(unixPrefix, StringComparison.Ordinal) && dockerHost.Length > unixPrefix.Length)
            return new(false, dockerHost[unixPrefix.Length..]);

        // npipe:////./pipe/docker_engine (or \\.\pipe\docker_engine). Only the local machine's "." is accepted: a pipe
        // on another host would be silently swapped for a local one, since the client always connects to ".".
        const string pipePrefix = "npipe://";
        const string localPipes = "//./pipe/";
        if (dockerHost.StartsWith(pipePrefix, StringComparison.Ordinal))
        {
            var rest = dockerHost[pipePrefix.Length..].Replace('\\', '/');
            var name = rest.StartsWith(localPipes, StringComparison.OrdinalIgnoreCase) ? rest[localPipes.Length..] : "";
            if (name.Length > 0 && !name.Contains('/', StringComparison.Ordinal))
                return new(true, name);
        }

        throw new NotSupportedException("DOCKER_HOST must be a local unix:// socket or npipe:// pipe.");
    }

    public override string ToString() => IsPipe ? $"npipe:////./pipe/{Address}" : $"unix://{Address}";
}
