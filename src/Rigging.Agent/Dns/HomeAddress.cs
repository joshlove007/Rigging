using System.Net;
using Rigging.Agent.Inventory;

namespace Rigging.Agent.Dns;

/// <summary>
/// This network's public IPv4 address, as the agent reads it itself: from the address services built in here, at least
/// two of which have to give the same one. Nothing Rigging sends (an address service's URL, a router connection) has a
/// say, since <c>dns.follow</c> and <c>dns.keep</c> rely on it.
/// </summary>
internal sealed class HomeAddress(HttpMessageHandler handler, TimeProvider time) : IDisposable
{
    internal static readonly IReadOnlyList<Uri> Services =
    [
        new("https://api.ipify.org"), new("https://checkip.amazonaws.com"), new("https://ipv4.icanhazip.com"),
    ];

    private readonly HttpClient _http = new(handler) { Timeout = TimeSpan.FromSeconds(10), MaxResponseContentBufferSize = 256 };
    private readonly SemaphoreSlim _one = new(1, 1);
    // Timed with the elapsed-time counter, so setting the clock back doesn't make a reading last.
    private (IPAddress? Address, string? Problem, long At)? _last;

    /// <summary>How long one reading serves, so moving many records asks once.</summary>
    internal TimeSpan CacheFor { get; set; } = TimeSpan.FromSeconds(30);

    public static HttpMessageHandler CreateHandler() => RegistryHttp.CreateHandler();

    public void Dispose()
    {
        _http.Dispose();
        _one.Dispose();
    }

    /// <summary>The address, or why it couldn't be confirmed.</summary>
    public async Task<(IPAddress? Address, string? Problem)> ReadAsync(CancellationToken ct)
    {
        await _one.WaitAsync(ct);
        try
        {
            if (_last is { } last && time.GetElapsedTime(last.At) < CacheFor)
            {
                return (last.Address, last.Problem);
            }

            var answers = (await Task.WhenAll(Services.Select(s => AskAsync(s, ct)))).OfType<IPAddress>().ToList();
            var agreed = answers.GroupBy(a => a).Where(g => g.Count() >= 2).Select(g => g.Key).ToList();
            var address = agreed.Count == 1 ? agreed[0] : null;
            var problem = address is not null
                ? null
                : $"This host's agent couldn't confirm this network's public IP address. It asks {string.Join(", ", Services.Select(s => s.Host))} "
                    + "itself, and two of them have to give the same one"
                    + (answers.Count < 2 ? $", but {(answers.Count == 0 ? "none" : "only one")} answered." : ", but they didn't agree.");
            _last = (address, problem, time.GetTimestamp());
            return (address, problem);
        }
        finally
        {
            _one.Release();
        }
    }

    // Null for no answer, or one that isn't a public IPv4 address.
    private async Task<IPAddress?> AskAsync(Uri service, CancellationToken ct)
    {
        try
        {
            var text = (await _http.GetStringAsync(service, ct)).Trim();
            return IPAddress.TryParse(text, out var address) && address.ToString() == text && DnsRecords.IsPublicV4(address)
                ? address
                : null;
        }
        catch (Exception e) when (e is HttpRequestException or IOException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return null;
        }
    }
}
