using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using Rigging.Contracts;

namespace Rigging.Agent.Docker;

/// <summary>
/// The agent's container write client (docs/design-host-control.md A.1), separate from the GET-only
/// <see cref="DockerClient"/>. It knows only the paths below, as constants, and sends no body and no query. It starts,
/// stops, restarts and deletes a container, or deletes a network, by its full id, and probes which write calls the Docker path lets through, on a random name
/// that can't exist: the socket proxy's 403 means blocked, Docker's own 404 means allowed. Before the probe sends a
/// write, Docker is asked whether anything has that name, so it changes nothing.
/// </summary>
internal sealed class DockerWriteClient : IContainerWrites, IDisposable
{
    public const string StartPath = "/containers/{0}/start";
    public const string StopPath = "/containers/{0}/stop";
    public const string RestartPath = "/containers/{0}/restart";
    // No query, ever: Docker's defaults refuse a running container (force) and keep anonymous volumes (v), and the
    // socket proxy, which checks only paths, couldn't stop either.
    public const string RemoveContainerPath = "/containers/{0}";
    public const string RemoveNetworkPath = "/networks/{0}";

    // What the reads and writes below are asked at, as DockerClient asks its own.
    private const string PingPath = "/_ping";

    private string? _apiPrefix;

    // The two reads the probe checks its made-up name with.
    private const string InspectPath = "/containers/{0}/json";
    private const string NetworksPath = "/networks";

    /// <summary>The write calls stage 2 needs, as people read them, with the method and path each probe sends.</summary>
    public static readonly IReadOnlyList<(string Call, HttpMethod Method, string Path)> Calls =
    [
        ("POST /containers/{id}/start", HttpMethod.Post, StartPath),
        ("POST /containers/{id}/stop", HttpMethod.Post, StopPath),
        ("POST /containers/{id}/restart", HttpMethod.Post, RestartPath),
        ("DELETE /containers/{id}", HttpMethod.Delete, RemoveContainerPath),
        ("DELETE /networks/{id}", HttpMethod.Delete, RemoveNetworkPath),
    ];

    private static readonly TimeSpan ReadTimeout = TimeSpan.FromSeconds(15);

    /// <summary>A stop waits for the container's own stop timeout, which can be long.</summary>
    private static readonly TimeSpan WriteTimeout = TimeSpan.FromMinutes(10);

    private readonly HttpClient _http;

    internal DockerWriteClient(HttpMessageHandler handler)
    {
        _http = new HttpClient(handler)
        {
            BaseAddress = new Uri("http://docker/"),
            Timeout = Timeout.InfiniteTimeSpan,
            MaxResponseContentBufferSize = DockerClient.DefaultMaxBodyBytes,
        };
    }

    public static DockerWriteClient FromEnvironment()
    {
        var endpoint = DockerEndpoint.Parse(Environment.GetEnvironmentVariable("DOCKER_HOST"));
        return new DockerWriteClient(new SocketsHttpHandler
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

    public async Task<WriteAnswer> WriteAsync(ContainerWrite write, string id, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(id);
        if (id.Length != 64 || !id.All(char.IsAsciiHexDigitLower))
        {
            throw new ArgumentException("Not a full id.", nameof(id));
        }

        var (method, path) = write switch
        {
            ContainerWrite.Start => (HttpMethod.Post, StartPath),
            ContainerWrite.Stop => (HttpMethod.Post, StopPath),
            ContainerWrite.Restart => (HttpMethod.Post, RestartPath),
            ContainerWrite.Remove => (HttpMethod.Delete, RemoveContainerPath),
            ContainerWrite.RemoveNetwork => (HttpMethod.Delete, RemoveNetworkPath),
            _ => throw new ArgumentOutOfRangeException(nameof(write)),
        };
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(WriteTimeout);
        try
        {
            if (!await NegotiateAsync(limit.Token, ct))
            {
                return new(WriteOutcome.Failed, "Docker didn't answer /_ping.");
            }

            using var request = new HttpRequestMessage(method, Relative(path, id));
            using var response = await _http.SendAsync(request, limit.Token);
            if (response.StatusCode is HttpStatusCode.NoContent or HttpStatusCode.OK)
            {
                return new(WriteOutcome.Done);
            }

            var body = await response.Content.ReadAsStringAsync(limit.Token);
            return response.StatusCode switch
            {
                HttpStatusCode.NotModified => new(WriteOutcome.Already),
                HttpStatusCode.NotFound => new(WriteOutcome.Gone),
                // Docker itself answers 403 for some refusals (a network still in use), with a JSON message.
                HttpStatusCode.Forbidden when !body.TrimStart().StartsWith('{') => new(WriteOutcome.Blocked),
                HttpStatusCode.MethodNotAllowed => new(WriteOutcome.Blocked),
                var status => new(WriteOutcome.Failed, $"{(int)status} {body}"),
            };
        }
        catch (Exception e) when (e is HttpRequestException or IOException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return new(WriteOutcome.Failed, e.Message);
        }
    }

    /// <summary>
    /// Which of <see cref="Calls"/> get through, each tried once on a name that can't exist. A call whose name Docker
    /// couldn't confirm to be unused isn't sent, and reads as <see cref="ProbeStates.Unknown"/>.
    /// </summary>
    public async Task<IReadOnlyList<WriteCall>> ProbeAsync(CancellationToken ct)
    {
        var name = "rigging-probe-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(ReadTimeout);
        var reachable = await NegotiateAsync(limit.Token, ct);
        var noContainer = reachable && await NoContainerAsync(name, limit.Token, ct);
        var noNetwork = reachable && await NoNetworkAsync(name, limit.Token, ct);
        var results = new List<WriteCall>();
        foreach (var (call, method, path) in Calls)
        {
            if (!(path == RemoveNetworkPath ? noNetwork : noContainer))
            {
                results.Add(new WriteCall(call, ProbeStates.Unknown));
                continue;
            }

            string state;
            try
            {
                using var request = new HttpRequestMessage(method, Relative(path, name));
                using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit.Token);
                state = response.StatusCode switch
                {
                    HttpStatusCode.NotFound => ProbeStates.Allowed,
                    HttpStatusCode.Forbidden or HttpStatusCode.MethodNotAllowed => ProbeStates.Blocked,
                    _ => ProbeStates.Unknown,
                };
            }
            catch (Exception e) when (e is HttpRequestException or IOException || (e is OperationCanceledException && !ct.IsCancellationRequested))
            {
                state = ProbeStates.Unknown;
            }

            results.Add(new WriteCall(call, state));
        }

        return results;
    }

    private async Task<bool> NegotiateAsync(CancellationToken limit, CancellationToken ct)
    {
        if (_apiPrefix is not null)
        {
            return true;
        }

        try
        {
            using var response = await _http.GetAsync(new Uri(PingPath.TrimStart('/'), UriKind.Relative), HttpCompletionOption.ResponseHeadersRead, limit);
            if (!response.IsSuccessStatusCode)
            {
                return false;
            }

            _apiPrefix = DockerClient.ApiPrefix(response.Headers.TryGetValues("Api-Version", out var values) ? values.FirstOrDefault() : null);
            return true;
        }
        catch (Exception e) when (e is HttpRequestException or IOException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return false;
        }
    }

    private async Task<bool> NoContainerAsync(string name, CancellationToken limit, CancellationToken ct)
    {
        try
        {
            using var response = await _http.GetAsync(Relative(InspectPath, name), HttpCompletionOption.ResponseHeadersRead, limit);
            return response.StatusCode == HttpStatusCode.NotFound;
        }
        catch (Exception e) when (e is HttpRequestException or IOException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return false;
        }
    }

    // The network list rather than an inspect: the proxy's read rules already allow the list.
    private async Task<bool> NoNetworkAsync(string name, CancellationToken limit, CancellationToken ct)
    {
        try
        {
            using var response = await _http.GetAsync(Relative(NetworksPath, name), limit);
            return response.StatusCode == HttpStatusCode.OK
                && !(await response.Content.ReadAsStringAsync(limit)).Contains(name, StringComparison.Ordinal);
        }
        catch (Exception e) when (e is HttpRequestException or IOException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return false;
        }
    }

    private Uri Relative(string path, string name) =>
        new($"{_apiPrefix}/{string.Format(CultureInfo.InvariantCulture, path, name).TrimStart('/')}", UriKind.Relative);

    /// <summary>The lines to add to the socket proxy's <c>command:</c> so the calls stage 2 needs get through.</summary>
    public static IReadOnlyList<string> ProxyLines { get; } =
    [
        @"- '-allowPOST=(/v[\d.]+)?/containers/[a-zA-Z0-9][a-zA-Z0-9_.-]*/(start|stop|restart)'",
        @"- '-allowDELETE=(/v[\d.]+)?/(containers|networks)/[a-zA-Z0-9][a-zA-Z0-9_.-]*'",
    ];

    public void Dispose() => _http.Dispose();
}
