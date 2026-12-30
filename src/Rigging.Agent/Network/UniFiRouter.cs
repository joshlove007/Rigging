using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Rigging.Contracts;

namespace Rigging.Agent.Network;

/// <summary>How to reach one UniFi console. The key only ever goes to <see cref="Url"/>.</summary>
/// <param name="Fingerprint">The console certificate's SHA-256, as hex, when it isn't publicly trusted.</param>
internal sealed record UniFiConnection(Uri Url, string ApiKey, string Site, string? Fingerprint)
{
    public override string ToString() => $"UniFi {Url} site {Site}";
}

/// <summary>
/// The UniFi Network app on a UniFi OS console, with a local API key in <c>X-API-KEY</c>. The official integration API
/// has no port forwards, so this uses the Network app's own <c>/proxy/network/api/s/{site}</c> endpoints, which accept
/// the same key.
/// </summary>
internal sealed partial class UniFiRouter : IRouterProvider
{
    private const int MaxClients = 1000;

    private readonly UniFiConnection _connection;
    private readonly HttpClient _http;
    private string? _presented;
    private IReadOnlyList<JsonNode>? _devices;

    public UniFiRouter(UniFiConnection connection, HttpMessageHandler? handler = null)
    {
        _connection = connection;
        _http = new HttpClient(handler ?? CreateHandler(), disposeHandler: handler is null)
        {
            Timeout = TimeSpan.FromSeconds(20),
            MaxResponseContentBufferSize = 8 * 1024 * 1024,
        };
    }

    public void Dispose() => _http.Dispose();

    public string Identity => $"{_connection.Url.GetLeftPart(UriPartial.Authority)}|{_connection.Site}";

    /// <summary>Checks typed values: the connection, or why they aren't usable.</summary>
    public static (UniFiConnection? Connection, string? Problem) Read(string? url, string? apiKey, string? site, string? fingerprint)
    {
        if (!Uri.TryCreate(url?.Trim(), UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps
            || uri.UserInfo.Length > 0 || uri.Host.Length == 0)
        {
            return (null, "Enter the console's https address, such as https://192.168.1.1.");
        }

        if (string.IsNullOrWhiteSpace(apiKey))
        {
            return (null, "Enter the UniFi API key.");
        }

        // The header can't carry anything else, and the error must not echo the key.
        if (!apiKey.Trim().All(c => c is > ' ' and <= '~'))
        {
            return (null, "The API key has characters a key never has. Copy it again.");
        }

        var name = string.IsNullOrWhiteSpace(site) ? "default" : site.Trim();
        if (!SiteName().IsMatch(name))
        {
            return (null, "The site is its short name, such as default.");
        }

        string? pin = null;
        if (!string.IsNullOrWhiteSpace(fingerprint))
        {
            pin = fingerprint.Replace(":", "", StringComparison.Ordinal).Replace(" ", "", StringComparison.Ordinal)
                .Trim().ToUpperInvariant();
            if (!Sha256Hex().IsMatch(pin))
            {
                return (null, "A certificate fingerprint is the SHA-256: 64 hex digits, colons allowed.");
            }
        }

        return (new UniFiConnection(new Uri(uri.GetLeftPart(UriPartial.Authority)), apiKey.Trim(), name, pin), null);
    }

    /// <summary>Checks the key and site by reading the port forwards.</summary>
    public async Task<(bool Ok, string Message)> TestAsync(CancellationToken ct)
    {
        try
        {
            var forwards = await ForwardsAsync(ct);
            return (true, $"Connected to UniFi: site {_connection.Site}, {forwards.Count} port forward{(forwards.Count == 1 ? "" : "s")}.");
        }
        catch (RouterException e)
        {
            return (false, e.Message);
        }
    }

    public async Task<RouterInfo> InfoAsync(CancellationToken ct)
    {
        var health = await ListAsync("stat/health", ct);
        var devices = await RawDevicesAsync(ct);
        var wan = health.FirstOrDefault(h => Text(h, "subsystem") == "wan");
        var www = health.FirstOrDefault(h => Text(h, "subsystem") == "www");
        var gateway = devices.FirstOrDefault(d => Text(d, "type") is "ugw" or "udm" or "uxg");
        return new RouterInfo(
            Text(gateway, "name") ?? Text(wan, "gw_name"),
            Text(gateway, "model"),
            Text(gateway, "version") ?? Text(wan, "gw_version"),
            Text(wan, "status") ?? Text(www, "status"),
            Text(wan, "wan_ip") ?? Text(gateway?["wan1"], "ip"),
            Text(wan, "isp_name") ?? Text(www, "isp_name"),
            Number(gateway, "uptime"));
    }

    public async Task<IReadOnlyList<RouterDevice>> DevicesAsync(CancellationToken ct) =>
        [.. (await RawDevicesAsync(ct)).Select(d => new RouterDevice(
            Text(d, "name") ?? Text(d, "model") ?? Text(d, "mac") ?? "Device",
            Text(d, "type"), Text(d, "model"), Text(d, "ip"), Text(d, "mac"), Number(d, "state") == 1, Text(d, "version")))];

    public async Task<IReadOnlyList<RouterClient>> ClientsAsync(CancellationToken ct) =>
        [.. (await ListAsync("stat/sta", ct)).Take(MaxClients).Select(c => new RouterClient(
            Text(c, "name") ?? Text(c, "hostname") ?? Text(c, "oui") ?? Text(c, "mac") ?? "Unknown",
            Text(c, "ip") ?? Text(c, "fixed_ip"), Text(c, "mac"), Flag(c, "is_wired", false), Text(c, "network")))];

    public async Task<IReadOnlyList<RouterForward>> ForwardsAsync(CancellationToken ct) =>
        [.. (await ListAsync("rest/portforward", ct)).Select(Forward).OfType<RouterForward>()];

    public async Task<string> CreateForwardAsync(PortForwardSpec forward, CancellationToken ct)
    {
        var body = new JsonObject
        {
            ["pfwd_interface"] = "wan",
            ["destination_ip"] = "any",
            ["log"] = false,
        };
        Apply(body, forward);
        var data = await SendAsync(HttpMethod.Post, "rest/portforward", body, ct);
        return data.Select(f => Text(f, "_id")).OfType<string>().FirstOrDefault()
            ?? throw new RouterException("UniFi didn't return the new port forward. Check the list.", lost: true);
    }

    public async Task UpdateForwardAsync(string id, PortForwardSpec forward, string revision, CancellationToken ct)
    {
        var current = (await ListAsync("rest/portforward", ct)).FirstOrDefault(f => Text(f, "_id") == id) as JsonObject
            ?? throw new RouterException("That port forward is gone.");
        if (Revision(current) != revision)
        {
            throw new RouterException(RouterOperations.Changed);
        }

        var body = (JsonObject)current.DeepClone();
        Apply(body, forward);
        await SendAsync(HttpMethod.Put, $"rest/portforward/{Uri.EscapeDataString(id)}", body, ct);
    }

    public async Task DeleteForwardAsync(string id, CancellationToken ct) =>
        await SendAsync(HttpMethod.Delete, $"rest/portforward/{Uri.EscapeDataString(id)}", null, ct);

    private static void Apply(JsonObject body, PortForwardSpec forward)
    {
        body["name"] = forward.Name;
        body["enabled"] = forward.Enabled;
        body["src"] = forward.Source;
        body["dst_port"] = forward.ExternalPort;
        body["fwd"] = forward.ForwardIp;
        body["fwd_port"] = forward.ForwardPort;
        body["proto"] = forward.Protocol;
    }

    private static RouterForward? Forward(JsonNode f) =>
        f is JsonObject raw && Text(f, "_id") is { } id
            ? new RouterForward(id, new PortForwardSpec(
                Text(f, "name") ?? "", Text(f, "dst_port") ?? "", Text(f, "fwd") ?? "", Text(f, "fwd_port") ?? "",
                Text(f, "proto") ?? "tcp_udp", Text(f, "src") ?? "any", Flag(f, "enabled", true)), Revision(raw))
            : null;

    // Every setting, in name order, so the router's own ordering doesn't count as a change.
    private static string Revision(JsonObject forward)
    {
        var sorted = new JsonObject(forward.OrderBy(p => p.Key, StringComparer.Ordinal)
            .Select(p => KeyValuePair.Create(p.Key, p.Value?.DeepClone())));
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sorted.ToJsonString())))[..32];
    }

    private async Task<IReadOnlyList<JsonNode>> RawDevicesAsync(CancellationToken ct) =>
        _devices ??= await ListAsync("stat/device", ct);

    private Task<IReadOnlyList<JsonNode>> ListAsync(string path, CancellationToken ct) => SendAsync(HttpMethod.Get, path, null, ct);

    private async Task<IReadOnlyList<JsonNode>> SendAsync(HttpMethod method, string path, JsonObject? body, CancellationToken ct)
    {
        var write = method != HttpMethod.Get;
        using var request = new HttpRequestMessage(method,
            new Uri(_connection.Url, $"/proxy/network/api/s/{_connection.Site}/{path}"));
        request.Headers.TryAddWithoutValidation("X-API-KEY", _connection.ApiKey);
        request.Headers.Accept.ParseAdd("application/json");
        if (body is not null)
        {
            request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        }

        HttpStatusCode status;
        string text;
        try
        {
            using var response = await _http.SendAsync(request, ct);
            status = response.StatusCode;
            text = await response.Content.ReadAsStringAsync(ct);
        }
        catch (HttpRequestException e) when (e.InnerException is AuthenticationException && _presented is { } seen)
        {
            // The handshake failed, so nothing (the key included) was sent.
            var shown = string.Join(':', Enumerable.Range(0, 32).Select(i => seen.Substring(i * 2, 2)));
            throw new RouterException(_connection.Fingerprint is null
                ? $"The console's certificate isn't publicly trusted. If this is your console, pin its SHA-256 fingerprint: {shown}"
                : $"The console's certificate doesn't match the pinned fingerprint; it presents {shown}. Update the pin only if you replaced the certificate.");
        }
        catch (Exception e) when (e is HttpRequestException or IOException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            throw new RouterException(write
                ? "UniFi didn't answer, so the change may or may not have been made. Check the list."
                : "The agent couldn't reach the UniFi console at that address.", lost: write);
        }

        var (rc, message, data) = Parse(text);
        if (status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
        {
            throw new RouterException("UniFi refused the API key. Make one in UniFi Network under Settings, Control Plane, Integrations, with an admin account.");
        }

        if (status == HttpStatusCode.NotFound || message == "api.err.NoSiteContext")
        {
            throw new RouterException($"No UniFi Network site \"{_connection.Site}\" answered there. Check the address and site name.");
        }

        if ((int)status >= 500)
        {
            throw new RouterException($"UniFi failed with HTTP {(int)status}.", lost: write);
        }

        if ((int)status is < 200 or >= 300 || rc == "error")
        {
            var code = message is not null && ErrorCode().IsMatch(message) ? message : $"HTTP {(int)status}";
            throw new RouterException($"UniFi refused: {code}.");
        }

        return data ?? throw new RouterException("UniFi's answer made no sense. Check the address.", lost: write);
    }

    private static (string? Rc, string? Message, IReadOnlyList<JsonNode>? Data) Parse(string text)
    {
        try
        {
            var root = JsonNode.Parse(text) as JsonObject;
            var meta = root?["meta"];
            return (Text(meta, "rc"), Text(meta, "msg"),
                root?["data"] is JsonArray data ? [.. data.OfType<JsonNode>()] : null);
        }
        catch (JsonException)
        {
            return (null, null, null);
        }
    }

    // No redirects and no proxy, so the key only ever goes to the console.
    private SocketsHttpHandler CreateHandler() => new()
    {
        AllowAutoRedirect = false,
        UseProxy = false,
        UseCookies = false,
        SslOptions = new SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
            {
                if (certificate is null)
                {
                    return false;
                }

                _presented = Convert.ToHexString(SHA256.HashData(certificate.GetRawCertData()));
                // A pin replaces the usual checks: the UniFi default certificate names nothing you'd type.
                return _connection.Fingerprint is { } pin ? _presented == pin : errors == SslPolicyErrors.None;
            },
        },
    };

    private static string? Text(JsonNode? node, string field) =>
        (node as JsonObject)?[field] is JsonValue value
            ? value.GetValueKind() switch
            {
                JsonValueKind.String => value.GetValue<string>() is { Length: > 0 } s ? s : null,
                JsonValueKind.Number => value.ToJsonString(),
                _ => null,
            }
            : null;

    private static long? Number(JsonNode? node, string field) =>
        long.TryParse(Text(node, field), NumberStyles.Integer, CultureInfo.InvariantCulture, out var number) ? number : null;

    private static bool Flag(JsonNode? node, string field, bool fallback) =>
        (node as JsonObject)?[field] is JsonValue value
            ? value.GetValueKind() switch
            {
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.String => bool.TryParse(value.GetValue<string>(), out var flag) ? flag : fallback,
                _ => fallback,
            }
            : fallback;

    [GeneratedRegex(@"^[A-Za-z0-9_-]{1,64}\z")]
    private static partial Regex SiteName();

    [GeneratedRegex(@"^[0-9A-F]{64}\z")]
    private static partial Regex Sha256Hex();

    [GeneratedRegex(@"^api\.err\.[A-Za-z0-9]{1,64}\z")]
    private static partial Regex ErrorCode();
}
