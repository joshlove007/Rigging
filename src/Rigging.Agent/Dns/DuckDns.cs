using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Rigging.Agent.Settings;
using Rigging.Contracts;

namespace Rigging.Agent.Dns;

/// <summary>
/// DuckDNS's update API. A <c>name.duckdns.org</c> has one IPv4 and one IPv6 address, which every
/// <c>*.name.duckdns.org</c> shares, and a TXT record. It has no way to list an account's names, so the connection says
/// which ones Rigging manages. The token only ever goes to <c>www.duckdns.org</c>.
/// </summary>
internal sealed partial class DuckDns(
    HttpMessageHandler handler, Func<string, CancellationToken, Task<IPAddress[]>> resolve) : IProviderTest
{
    public const string Suffix = ".duckdns.org";

    /// <summary>A target that leaves the address to DuckDNS: the one it sees the agent coming from.</summary>
    public const string Automatic = "auto";

    public string Provider => ProviderCatalog.DuckDns;

    /// <summary>The names on the lines of a connection's <c>names</c>, or null when one isn't a DuckDNS name.</summary>
    public static IReadOnlyList<string>? Names(string? text)
    {
        var names = (text ?? "").Split(['\n', ',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(n => n.ToLowerInvariant().TrimEnd('.'))
            .Select(n => n.EndsWith(Suffix, StringComparison.Ordinal) ? n[..^Suffix.Length] : n)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        return names.All(n => Label().IsMatch(n)) ? names : null;
    }

    public async Task<(bool Ok, string Message)> TestAsync(ConnectionValues connection, CancellationToken ct)
    {
        if (Names(connection.Value("names")) is not { Count: > 0 } names || connection.Secret("token") is not { } token)
        {
            return (false, "Enter your DuckDNS names and token.");
        }

        var set = new List<string>();
        var unset = new List<string>();
        foreach (var name in names)
        {
            if (await ResolveAsync(name, ct) is not { } current)
            {
                return (false, $"{name}{Suffix} couldn't be looked up just now. Try again.");
            }

            if (current.Count == 0)
            {
                // Nothing can be written without changing something, so there's nothing to try the token with.
                unset.Add(name + Suffix);
                continue;
            }

            // Sending the address it already has proves the token owns the name and changes nothing.
            if (await AddressAsync(name, token, current[0], ct) is { } problem)
            {
                return (false, $"{name}{Suffix}: {problem}");
            }

            set.Add(name + Suffix);
        }

        var message = set.Count > 0 ? $"DuckDNS accepted the token for {string.Join(", ", set)}. " : "";
        return (true, unset.Count == 0 ? message.TrimEnd()
            : $"{message}{string.Join(", ", unset)} has no address yet, so the token is checked when Rigging first publishes.");
    }

    /// <summary>Sets the name's IPv4 or IPv6 address; null lets DuckDNS use the agent's public address.</summary>
    /// <returns>Null when done, otherwise why not.</returns>
    public Task<string?> AddressAsync(string name, string token, IPAddress? address, CancellationToken ct) =>
        UpdateAsync(name, token, address is null ? ""
            : address.AddressFamily == AddressFamily.InterNetworkV6 ? $"&ipv6={Uri.EscapeDataString(address.ToString())}"
            : $"&ip={address}", ct);

    /// <summary>Sets the name's TXT record, or clears it for null.</summary>
    public Task<string?> TextAsync(string name, string token, string? value, CancellationToken ct) =>
        UpdateAsync(name, token, value is null ? "&txt=none&clear=true" : $"&txt={Uri.EscapeDataString(value)}", ct);

    /// <summary>What the name resolves to now: empty when it has no address, null when it couldn't be looked up.</summary>
    public async Task<IReadOnlyList<IPAddress>?> ResolveAsync(string name, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            return await resolve(name + Suffix, limit.Token).WaitAsync(limit.Token);
        }
        catch (SocketException e) when (e.SocketErrorCode is SocketError.HostNotFound or SocketError.NoData)
        {
            return [];
        }
        catch (Exception e) when (e is SocketException or ArgumentException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return null;
        }
    }

    private async Task<string?> UpdateAsync(string name, string token, string query, CancellationToken ct)
    {
        try
        {
            using var http = new HttpClient(handler, disposeHandler: false)
            {
                Timeout = TimeSpan.FromSeconds(20),
                MaxResponseContentBufferSize = 4096,
            };
            using var response = await http.GetAsync(new Uri(
                $"https://www.duckdns.org/update?domains={name}&token={Uri.EscapeDataString(token)}{query}"), ct);
            var answer = response.IsSuccessStatusCode ? (await response.Content.ReadAsStringAsync(ct)).Trim() : "";
            return answer.StartsWith("OK", StringComparison.Ordinal) ? null
                : answer.StartsWith("KO", StringComparison.Ordinal)
                    ? "DuckDNS refused. Check the token, and that the name is one of yours."
                    : $"DuckDNS answered {(int)response.StatusCode}.";
        }
        catch (Exception e) when (e is HttpRequestException or IOException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return "The agent couldn't reach DuckDNS.";
        }
    }

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z")]
    private static partial Regex Label();
}
