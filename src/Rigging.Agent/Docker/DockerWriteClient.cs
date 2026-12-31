using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using Rigging.Contracts;

namespace Rigging.Agent.Docker;

/// <summary>
/// The agent's container write client (docs/design-host-control.md A.1), separate from the GET-only
/// <see cref="DockerClient"/>. It knows only the paths below, as constants, and sends no body. Stage 1 uses it only to
/// probe which write calls the Docker path lets through, on a random container name that can't exist: the socket
/// proxy's 403 means blocked, Docker's own 404 means allowed. Nothing exists under that name, so nothing changes.
/// </summary>
internal sealed class DockerWriteClient : IDisposable
{
    public const string StartPath = "/containers/{0}/start";
    public const string StopPath = "/containers/{0}/stop";
    public const string RestartPath = "/containers/{0}/restart";
    public const string RemoveContainerPath = "/containers/{0}?v=false";
    public const string RemoveNetworkPath = "/networks/{0}";

    /// <summary>The write calls stage 2 needs, as people read them, with the method and path each probe sends.</summary>
    public static readonly IReadOnlyList<(string Call, HttpMethod Method, string Path)> Calls =
    [
        ("POST /containers/{id}/start", HttpMethod.Post, StartPath),
        ("POST /containers/{id}/stop", HttpMethod.Post, StopPath),
        ("POST /containers/{id}/restart", HttpMethod.Post, RestartPath),
        ("DELETE /containers/{id}", HttpMethod.Delete, RemoveContainerPath),
        ("DELETE /networks/{id}", HttpMethod.Delete, RemoveNetworkPath),
    ];

    private readonly HttpClient _http;

    internal DockerWriteClient(HttpMessageHandler handler)
    {
        _http = new HttpClient(handler) { BaseAddress = new Uri("http://docker/"), Timeout = TimeSpan.FromSeconds(15) };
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

    /// <summary>Which of <see cref="Calls"/> get through, each tried once on a name that can't exist.</summary>
    public async Task<IReadOnlyList<WriteCall>> ProbeAsync(CancellationToken ct)
    {
        var name = "rigging-probe-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var results = new List<WriteCall>();
        foreach (var (call, method, path) in Calls)
        {
            string state;
            try
            {
                using var request = new HttpRequestMessage(method, new Uri(string.Format(CultureInfo.InvariantCulture, path, name).TrimStart('/'), UriKind.Relative));
                using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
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

    /// <summary>The lines to add to the socket proxy's <c>command:</c> so the calls stage 2 needs get through.</summary>
    public static IReadOnlyList<string> ProxyLines { get; } =
    [
        @"- '-allowPOST=(/v[\d.]+)?/containers/[a-zA-Z0-9][a-zA-Z0-9_.-]*/(start|stop|restart)'",
        @"- '-allowDELETE=(/v[\d.]+)?/(containers|networks)/[a-zA-Z0-9][a-zA-Z0-9_.-]*'",
    ];

    public void Dispose() => _http.Dispose();
}
