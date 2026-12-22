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

    private readonly HttpClient http;
    private string? apiPrefix;

    internal DockerClient(HttpMessageHandler handler, string endpoint)
    {
        http = new HttpClient(handler) { BaseAddress = new Uri("http://docker/"), Timeout = TimeSpan.FromSeconds(30) };
        Endpoint = endpoint;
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
    /// parses the answer. Returns null when Docker answers 404.
    /// </summary>
    public async Task<T?> GetJsonAsync<T>(string path, JsonTypeInfo<T> type, CancellationToken ct) where T : class
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(type);
        if (!path.StartsWith('/') || path.StartsWith("//", StringComparison.Ordinal) || path.Contains("..", StringComparison.Ordinal))
            throw new ArgumentException("The path must be an absolute API path.", nameof(path));

        apiPrefix ??= await NegotiateAsync(ct);
        using var response = await GetAsync(apiPrefix + path, ct);
        if (response.StatusCode == HttpStatusCode.NotFound)
            return null;
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"Docker answered {(int)response.StatusCode} to GET {path}.", null, response.StatusCode);

        await using var body = await response.Content.ReadAsStreamAsync(ct);
        return await JsonSerializer.DeserializeAsync(body, type, ct);
    }

    public void Dispose() => http.Dispose();

    // The daemon tells us its API version in a header on /_ping; we use it, capped at the newest one we know.
    private async Task<string> NegotiateAsync(CancellationToken ct)
    {
        using var response = await GetAsync("_ping", ct);
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"Docker answered {(int)response.StatusCode} to GET /_ping.", null, response.StatusCode);

        var version = MaxApiVersion;
        if (response.Headers.TryGetValues("Api-Version", out var values)
            && Version.TryParse(values.FirstOrDefault(), out var server) && server < MaxApiVersion)
            version = server;
        return string.Create(CultureInfo.InvariantCulture, $"v{version.Major}.{version.Minor}");
    }

    // The only place a request is made. Always GET, never a body.
    private async Task<HttpResponseMessage> GetAsync(string relativeUri, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(relativeUri, UriKind.Relative));
        return await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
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

        // npipe:////./pipe/docker_engine: the pipe name is what follows "/pipe/".
        const string pipePrefix = "npipe://";
        if (dockerHost.StartsWith(pipePrefix, StringComparison.Ordinal))
        {
            var rest = dockerHost[pipePrefix.Length..].Replace('\\', '/');
            var at = rest.IndexOf("/pipe/", StringComparison.OrdinalIgnoreCase);
            var name = at >= 0 ? rest[(at + "/pipe/".Length)..] : "";
            if (name.Length > 0 && !name.Contains('/', StringComparison.Ordinal))
                return new(true, name);
        }

        throw new NotSupportedException("DOCKER_HOST must be a local unix:// socket or npipe:// pipe.");
    }

    public override string ToString() => IsPipe ? $"npipe:////./pipe/{Address}" : $"unix://{Address}";
}
