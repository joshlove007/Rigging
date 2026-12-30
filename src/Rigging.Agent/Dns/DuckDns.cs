using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Rigging.Agent.Settings;
using Rigging.Contracts;

namespace Rigging.Agent.Dns;

/// <summary>A <see cref="DnsStates"/> state for one DuckDNS call, and why.</summary>
internal sealed record DuckAnswer(string State, string Message);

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
        if (Names(connection.Value("names")) is not { Count: > 0 } names || connection.Secret("token") is null)
        {
            return (false, "Enter your DuckDNS names and token.");
        }

        // Every DuckDNS call writes something, and a test mustn't, so only the names are looked up.
        var found = new List<string>();
        foreach (var name in names)
        {
            var addresses = await ResolveAsync(name, ct);
            found.Add(addresses is null ? $"{name}{Suffix} couldn't be looked up just now"
                : addresses.Count == 0 ? $"{name}{Suffix} has no address yet"
                : $"{name}{Suffix} points at {string.Join(", ", addresses)}");
        }

        return (true, $"Nothing was changed. {string.Join("; ", found)}. DuckDNS can't check a token without changing "
            + "something, so it's checked when Rigging first sets an address.");
    }

    /// <summary>Sets the name's IPv4 or IPv6 address; null lets DuckDNS use the agent's public address.</summary>
    public Task<DuckAnswer> AddressAsync(string name, string token, IPAddress? address, CancellationToken ct) =>
        UpdateAsync(name, token, address is null ? ""
            : address.AddressFamily == AddressFamily.InterNetworkV6 ? $"&ipv6={Uri.EscapeDataString(address.ToString())}"
            : $"&ip={address}", ct);

    /// <summary>Sets the name's TXT record, or clears it for null.</summary>
    public Task<DuckAnswer> TextAsync(string name, string token, string? value, CancellationToken ct) =>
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

    private async Task<DuckAnswer> UpdateAsync(string name, string token, string query, CancellationToken ct)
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
            return answer.StartsWith("OK", StringComparison.Ordinal) ? new(DnsStates.Applied, "Done.")
                : answer.StartsWith("KO", StringComparison.Ordinal)
                    ? new(DnsStates.Refused, "DuckDNS refused. Check the token, and that the name is one of yours.")
                    : new(DnsStates.Unknown, $"DuckDNS answered {(int)response.StatusCode}, so it may or may not have changed.");
        }
        catch (Exception e) when (e is HttpRequestException or IOException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return new(DnsStates.Unknown, "DuckDNS didn't answer, so it may or may not have changed.");
        }
    }

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z")]
    private static partial Regex Label();
}
