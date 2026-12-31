using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using Rigging.Agent.Dns;
using Rigging.Agent.Settings;
using Rigging.Contracts;

namespace Rigging.Agent.Vpn;

/// <summary>
/// <c>vpn.status</c>: asks each running gluetun's control server where it goes out from, its status and its forwarded
/// ports, and reads this network's own public address to compare with. Only GET requests, to the address saved for that
/// container or else to port 8000 where the inventory says it can be reached. A saved API key only goes to the address
/// it was saved for. Nothing of a container's environment or logs is read, and no new Docker call is needed.
/// </summary>
internal sealed class GluetunReader(
    Func<IAgentOperations> docker, Func<IReadOnlyList<ConnectionValues>> saved, HomeAddress home,
    Func<IReadOnlyList<string>> hostAddresses, HttpMessageHandler handler, TimeProvider time) : IProviderTest, IDisposable
{
    internal const int ControlPort = 8000;

    private const int MaxContainers = 10;
    private const int MaxCandidates = 6;
    private const int MaxBody = 16 * 1024;

    internal static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(3);

    private readonly HttpClient _http = new(handler, disposeHandler: false)
    {
        Timeout = RequestTimeout,
        MaxResponseContentBufferSize = MaxBody,
    };

    public string Provider => ProviderCatalog.Gluetun;

    /// <summary>No redirects and no proxy, so a key only ever goes where it was saved for.</summary>
    public static HttpMessageHandler CreateHandler() =>
        new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false, ConnectTimeout = RequestTimeout };

    public void Dispose()
    {
        _http.Dispose();
        handler.Dispose();
    }

    public async Task<VpnReport> ReadAsync(CancellationToken ct)
    {
        var inventory = await docker().InventoryListAsync(ct);
        var vpns = VpnContainers.Find(inventory).Where(c => VpnContainers.IsGluetun(c.Image.Reference)).Take(MaxContainers).ToList();
        if (vpns.Count == 0)
        {
            return new(time.GetUtcNow(), null, null, []);
        }

        var connections = saved();
        var own = home.ReadAsync(ct);
        var readings = await Task.WhenAll(vpns.Select(v => v.State == ContainerState.Running
            ? ReadOneAsync(v, connections.FirstOrDefault(c => c.Value("container") == v.Name), ct)
            : Task.FromResult(new VpnReading(v.Name, "The container isn't running."))));
        var (address, problem) = await own;
        return new(time.GetUtcNow(), address?.ToString(), problem, readings);
    }

    /// <summary>The saved connection's test: the control server answers with the saved or typed key.</summary>
    public async Task<(bool Ok, string Message)> TestAsync(ConnectionValues connection, CancellationToken ct)
    {
        if (Address(connection.Value("url")) is not { } address)
        {
            return (false, "Enter the control server's address, such as http://192.168.1.10:8000.");
        }

        var reading = await AskAsync("", address, connection.Secret("apiKey"), ct);
        return reading switch
        {
            null => (false, "Nothing that looks like gluetun's control server answers there."),
            { Problem: { } problem } => (false, problem),
            { PublicIp: null } => (true, "Connected. It doesn't know its public address yet: the tunnel may still be connecting."),
            _ => (true, $"Connected: it goes out from {reading.PublicIp}{(reading.Country is null ? "" : $" ({reading.Country})")}."),
        };
    }

    private async Task<VpnReading> ReadOneAsync(ContainerInfo vpn, ConnectionValues? connection, CancellationToken ct)
    {
        if (connection is not null)
        {
            if (Address(connection.Value("url")) is not { } address)
            {
                return new(vpn.Name, "The saved control server address isn't usable.");
            }

            return await AskAsync(vpn.Name, address, connection.Secret("apiKey"), ct)
                ?? new(vpn.Name, "Its control server didn't answer at the saved address.");
        }

        var candidates = Candidates(vpn, hostAddresses());
        foreach (var candidate in candidates)
        {
            if (await AskAsync(vpn.Name, candidate, null, ct) is { } reading)
            {
                return reading;
            }
        }

        return new(vpn.Name, candidates.Any(c => PublishedPorts(vpn).Contains(c.Port))
            ? "Its control server didn't answer on the published port."
            : "Rigging can't reach its control server. Publish port 8000 for this container, or set its address below.");
    }

    private static IEnumerable<int> PublishedPorts(ContainerInfo vpn) =>
        vpn.Ports.Where(p => p is { ContainerPort: ControlPort, Protocol: "tcp", HostPort: > 0 }).Select(p => p.HostPort);

    /// <summary>
    /// Where port 8000 of the container may answer: where it's published, on the address it's bound to or else the
    /// host's own, and then on the container's own addresses (which the agent reaches when it shares a network).
    /// </summary>
    internal static IReadOnlyList<Uri> Candidates(ContainerInfo vpn, IReadOnlyList<string> hostAddresses)
    {
        var found = new List<(string Ip, int Port)>();
        foreach (var binding in vpn.Ports.Where(p => p is { ContainerPort: ControlPort, Protocol: "tcp", HostPort: > 0 }))
        {
            if (binding.HostIp is "0.0.0.0" or "::")
            {
                found.AddRange(hostAddresses.Select(a => (a, binding.HostPort)));
            }
            else
            {
                found.Add((binding.HostIp, binding.HostPort));
            }
        }

        found.AddRange(vpn.Networks.Where(n => n.IpAddress is not null).Select(n => (n.IpAddress!, ControlPort)));
        return
        [
            .. found.Distinct()
                .Select(f => IPAddress.TryParse(f.Ip, out var ip)
                    ? new UriBuilder(Uri.UriSchemeHttp, ip.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{ip}]" : ip.ToString(), f.Port).Uri
                    : null)
                .OfType<Uri>()
                .Take(MaxCandidates),
        ];
    }

    /// <summary>The host's addresses, and the gateway of the agent's own network, which leads to published ports too.</summary>
    public static IReadOnlyList<string> HostAddresses()
    {
        var found = new List<string>(Inventory.HostAddressReader.Live.Read());
        try
        {
            found.AddRange(NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .SelectMany(n => n.GetIPProperties().GatewayAddresses)
                .Select(g => g.Address)
                .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any))
                .Select(a => a.ToString()));
        }
        catch (Exception e) when (e is NetworkInformationException or PlatformNotSupportedException)
        {
            // The host's addresses are all there is.
        }

        return [.. found.Distinct(StringComparer.Ordinal)];
    }

    private static Uri? Address(string? url) =>
        Uri.TryCreate(url?.Trim(), UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)
        && uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0 ? uri : null;

    /// <summary>Null when nothing there answers like gluetun's control server.</summary>
    private async Task<VpnReading?> AskAsync(string container, Uri address, string? key, CancellationToken ct)
    {
        var first = await GetAsync(address, "v1/publicip/ip", key, ct);
        if (first.Status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
        {
            return new(container, key is null
                ? "Its control server asks for a key. Add it below, with the server's address."
                : "Its control server didn't accept the saved key for the public address.");
        }

        using var ip = first.Body;
        if (ip is null || ip.RootElement.ValueKind != JsonValueKind.Object || !ip.RootElement.TryGetProperty("public_ip", out var value)
            || value.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        var publicIp = IPAddress.TryParse(value.GetString(), out var parsed)
            ? (parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed).ToString()
            : null;

        string? status = null;
        using (var answer = (await GetAsync(address, "v1/vpn/status", key, ct)).Body)
        {
            if (answer is not null && Text(answer.RootElement, "status") is { Length: <= 20 } said && said.All(char.IsAsciiLetter))
            {
                status = said.ToLowerInvariant();
            }
        }

        return new(container, null, publicIp, Words(Text(ip.RootElement, "country")), Words(Text(ip.RootElement, "city")), status,
            await PortsAsync(address, key, ct));
    }

    // Gluetun 3.40 and newer answer /v1/portforward; older ones /v1/openvpn/portforwarded.
    private async Task<IReadOnlyList<int>?> PortsAsync(Uri address, string? key, CancellationToken ct)
    {
        foreach (var path in new[] { "v1/portforward", "v1/openvpn/portforwarded" })
        {
            using var answer = (await GetAsync(address, path, key, ct)).Body;
            if (answer is null || answer.RootElement.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var found = new List<JsonElement>();
            if (answer.RootElement.TryGetProperty("ports", out var many) && many.ValueKind == JsonValueKind.Array)
            {
                found.AddRange(many.EnumerateArray().Take(10));
            }
            else if (answer.RootElement.TryGetProperty("port", out var one))
            {
                found.Add(one);
            }
            else if (!answer.RootElement.TryGetProperty("ports", out _))
            {
                continue;
            }

            return
            [
                .. found.Select(p => p.ValueKind == JsonValueKind.Number && p.TryGetInt32(out var port) && port is > 0 and <= 65535 ? port : 0)
                    .Where(p => p > 0).Distinct(),
            ];
        }

        return null;
    }

    private async Task<(HttpStatusCode? Status, JsonDocument? Body)> GetAsync(Uri address, string path, string? key, CancellationToken ct)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"{address.AbsoluteUri.TrimEnd('/')}/{path}"));
            if (key is not null)
            {
                request.Headers.TryAddWithoutValidation("X-API-Key", key);
            }

            using var response = await _http.SendAsync(request, ct);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return (response.StatusCode, null);
            }

            return (response.StatusCode, JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct)));
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return (null, null);
        }
    }

    private static string? Text(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() : null;

    // A place name: letters and the punctuation names have, short. Anything else is dropped.
    private static string? Words(string? text) =>
        text is { Length: > 0 and <= 60 } && text.All(c => char.IsLetter(c) || c is ' ' or '.' or ',' or '\'' or '-' or '(' or ')'
            || char.GetUnicodeCategory(c) == UnicodeCategory.NonSpacingMark) ? text : null;
}
