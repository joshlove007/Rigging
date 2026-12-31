using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Rigging.Agent.Edge;

/// <summary>Caddy's admin API, over its Unix socket in the folder it shares with the agent.</summary>
/// <param name="handler">For tests; the real one connects to the socket.</param>
internal sealed class CaddyAdmin(string socket, Func<HttpMessageHandler>? handler = null)
{
    private static readonly Uri Address = new("http://localhost/");

    /// <summary>Whether it answers.</summary>
    public async Task<bool> AnswersAsync(CancellationToken ct)
    {
        try
        {
            using var http = Client();
            using var response = await http.GetAsync(new Uri(Address, "config/"), ct);
            return response.IsSuccessStatusCode;
        }
        catch (Exception e) when (Unreachable(e, ct))
        {
            return false;
        }
    }

    /// <summary>
    /// Has Caddy take a new configuration, certificates read again even when the text is the same. False when it isn't
    /// answering; it reads the configuration file when it starts. Throws <see cref="AgentRefusal"/> when it refuses one,
    /// and keeps the one it had.
    /// </summary>
    public async Task<bool> LoadAsync(string config, CancellationToken ct)
    {
        try
        {
            using var http = Client();
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(Address, "load"))
            {
                Content = new StringContent(config, Encoding.UTF8, "application/json"),
            };
            request.Headers.TryAddWithoutValidation("Cache-Control", "must-revalidate");
            using var response = await http.SendAsync(request, ct);
            if (response.IsSuccessStatusCode)
            {
                return true;
            }

            var detail = await response.Content.ReadAsStringAsync(ct);
            throw new AgentRefusal(
                $"Caddy refused the change (HTTP {(int)response.StatusCode}), so it kept what it had. "
                + ReadCommands.TerminalSafe(detail[..Math.Min(detail.Length, 300)]));
        }
        catch (Exception e) when (Unreachable(e, ct))
        {
            return false;
        }
    }

    private static bool Unreachable(Exception e, CancellationToken ct) =>
        e is HttpRequestException or IOException or SocketException || (e is OperationCanceledException && !ct.IsCancellationRequested);

    private HttpClient Client() => new(handler?.Invoke() ?? Socket(), disposeHandler: true) { Timeout = TimeSpan.FromSeconds(20) };

    private SocketsHttpHandler Socket() => new()
    {
        UseProxy = false,
        ConnectCallback = async (_, ct) =>
        {
            // Caddy can write in that folder, so what's there is only used if it isn't a link to some other socket.
            if (new FileInfo(socket).LinkTarget is not null)
            {
                throw new IOException("The admin socket is a link.");
            }

            var connection = new System.Net.Sockets.Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                await connection.ConnectAsync(new UnixDomainSocketEndPoint(socket), ct);
                return new NetworkStream(connection, ownsSocket: true);
            }
            catch
            {
                connection.Dispose();
                throw;
            }
        },
    };
}
