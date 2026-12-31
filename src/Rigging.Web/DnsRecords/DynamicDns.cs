using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Alerts;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Network;
using Rigging.Web.Settings;

namespace Rigging.Web.DnsRecords;

/// <summary>Where the watcher reads this network's public IPv4 address.</summary>
public enum WanSource
{
    /// <summary>The connected router (UniFi), which knows its own WAN address.</summary>
    Router,

    /// <summary>An address service the admin picks, which answers with the caller's address as plain text.</summary>
    Echo,
}

/// <summary>Dynamic DNS (FEAT-016): off until switched on in Settings > DNS providers.</summary>
public sealed record DynamicDnsSettings
{
    public const string Key = "dns.dynamic";
    public const string SavedAction = "settings.dns.dynamic";

    public bool Enabled { get; init; }

    public WanSource Source { get; init; } = WanSource.Router;

    /// <summary>For <see cref="WanSource.Echo"/>: an https address that answers with the caller's IP, such as <c>https://api.ipify.org</c>.</summary>
    public string? EchoUrl { get; init; }

    /// <summary>What's wrong with these settings, or null.</summary>
    public string? Problem()
    {
        if (!Enabled || Source != WanSource.Echo)
        {
            return null;
        }

        return Uri.TryCreate(EchoUrl?.Trim(), UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps
            && uri.UserInfo.Length == 0 && uri.Fragment.Length == 0 && !uri.IsLoopback
            ? null
            : "Enter the address service as an https:// address, such as https://api.ipify.org.";
    }

    public static async Task<DynamicDnsSettings> GetAsync(RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var stored = await db.Settings.AsNoTracking().Where(s => s.Key == Key).Select(s => s.Value).FirstOrDefaultAsync(ct);
        try
        {
            return stored is null ? new() : JsonSerializer.Deserialize<DynamicDnsSettings>(stored) ?? new();
        }
        catch (JsonException)
        {
            return new();
        }
    }

    /// <summary>Saves and audits; returns <see cref="Problem"/> instead when there is one.</summary>
    public async Task<string?> SaveAsync(RiggingDb db, string actor, string? address, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        if (Problem() is { } problem)
        {
            return problem;
        }

        var clean = this with { EchoUrl = Source == WanSource.Echo ? EchoUrl?.Trim() : null };
        await HomePortSettings.WriteAsync(db, Key, s => s.Value = JsonSerializer.Serialize(clean), actor, address, SavedAction,
            clean.Describe(), ct);
        return null;
    }

    public string Describe() => !Enabled ? "off"
        : Source == WanSource.Router ? "on, reading the router" : $"on, asking {new Uri(EchoUrl!).Host}";
}

/// <summary>The latest check, for the page.</summary>
public sealed record DynamicDnsCheck(DateTimeOffset At, bool Ok, string Message, string? Address = null);

/// <summary>
/// Watches this network's public IPv4 address and, when it changes, points Rigging's own A records (and DuckDNS names)
/// that pointed at the old one at the new one, updates "Your public IP", audits it and alerts. Records Rigging didn't
/// make, or that point anywhere else, are never touched. One that can't be updated is retried on every check until it is.
/// </summary>
public sealed partial class DynamicDnsWatcher(
    IServiceScopeFactory scopes, NetworkService network, DnsService dns, IHttpClientFactory http, TimeProvider time,
    ILogger<DynamicDnsWatcher> log) : BackgroundService
{
    public const string StateKey = "dns.dynamic.state";
    public const string ChangedAction = "dns.public-address.changed";
    public const string RetriedAction = "dns.public-address.retried";
    public const string UnreadableAction = "dns.public-address.unreadable";
    public const string Actor = "system (dynamic DNS)";
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);
    private const int MaxEchoBytes = 256;

    private readonly SemaphoreSlim _one = new(1, 1);
    private DynamicDnsCheck? _last;

    internal TimeSpan FirstDelay { get; init; } = TimeSpan.FromSeconds(30);

    public DynamicDnsCheck? Last => Volatile.Read(ref _last);

    /// <summary>Old addresses whose records still have to move, and whether the last read failed.</summary>
    internal sealed record State(List<string> Pending, bool Failing);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(FirstDelay, time, stoppingToken);
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    await CheckAsync(stoppingToken);
                }
                catch (Exception exception) when (exception is not OperationCanceledException)
                {
                    LogFailed(log, exception.GetType().Name);
                }

                await Task.Delay(Interval, time, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    /// <summary>One check, now; null when dynamic DNS is off.</summary>
    public async Task<DynamicDnsCheck?> CheckAsync(CancellationToken ct)
    {
        await _one.WaitAsync(ct);
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var settings = await DynamicDnsSettings.GetAsync(db, ct);
            if (!settings.Enabled)
            {
                Volatile.Write(ref _last, null);
                return null;
            }

            var state = await ReadStateAsync(db, ct);
            var (address, problem) = await ReadAddressAsync(settings, ct);
            if (address is null)
            {
                if (!state.Failing)
                {
                    // Once per run of failures, not every five minutes.
                    AgentAudit.Add(db, time, Actor, UnreadableAction, problem, null);
                    await WriteStateAsync(db, state with { Failing = true }, ct);
                }

                return Done(new(time.GetUtcNow(), false, problem!));
            }

            var expected = await PublicAddressSettings.GetAsync(db, ct);
            var old = expected.Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToList();
            var changed = !old.Contains(address);
            var pending = state.Pending.Union(old.Where(a => !a.Equals(address)).Select(a => a.ToString()), StringComparer.Ordinal)
                .Where(a => a != address.ToString()).ToList();
            if (changed)
            {
                // The new IPv4 address replaces the old ones; IPv6 addresses stay as they were.
                await PublicAddressSettings.SetAsync(db,
                    [address, .. expected.Where(a => a.AddressFamily != AddressFamily.InterNetwork)], Actor, null, ct);
            }

            if (pending.Count == 0)
            {
                await WriteStateAsync(db, new([], false), ct);
                return Done(new(time.GetUtcNow(), true, changed
                    ? $"Your public IP is {address}. Rigging's records will follow it from now on."
                    : $"Your public IP is still {address}.", address.ToString()));
            }

            var (updated, failed) = await MoveRecordsAsync(pending, address, ct);
            await WriteStateAsync(db, new(failed.Count == 0 ? [] : pending, false), ct);
            var what = Summary(updated, failed);
            if (changed || updated.Count > 0)
            {
                // Rigging's own words: the alert (AlertWatcher) quotes them.
                AgentAudit.Add(db, time, Actor, changed ? ChangedAction : RetriedAction,
                    changed ? $"Your public IP changed from {string.Join(", ", pending)} to {address}. {what}" : what, null);
                await db.SaveChangesAsync(CancellationToken.None);
            }

            return Done(new(time.GetUtcNow(), failed.Count == 0,
                $"Your public IP is {address}. {what}", address.ToString()));
        }
        finally
        {
            _one.Release();
        }
    }

    private DynamicDnsCheck Done(DynamicDnsCheck check)
    {
        Volatile.Write(ref _last, check);
        return check;
    }

    internal static string Summary(IReadOnlyList<string> updated, IReadOnlyList<string> failed)
    {
        var text = new StringBuilder();
        text.Append(updated.Count == 0 ? "No record needed changing." : $"Updated {Names(updated)}.");
        if (failed.Count > 0)
        {
            text.Append(CultureInfo.InvariantCulture, $" Couldn't update {Names(failed)} yet; Rigging tries again in 5 minutes.");
        }

        return text.ToString();

        static string Names(IReadOnlyList<string> names) => names.Count <= 5
            ? string.Join(", ", names)
            : string.Join(", ", names.Take(5)) + $" and {names.Count - 5} more";
    }

    // Rigging's own A records that point at an old address, and DuckDNS names that do.
    private async Task<(List<string> Updated, List<string> Failed)> MoveRecordsAsync(
        IReadOnlyList<string> pending, IPAddress address, CancellationToken ct)
    {
        var updated = new List<string>();
        var failed = new List<string>();
        var actor = new Actor(Actor);
        foreach (var zone in await dns.ZonesAsync(ct))
        {
            var view = await dns.ListAsync(zone.Host.Id, zone.Zone, ct);
            if (view.Problem is not null)
            {
                failed.Add(zone.Zone);
                continue;
            }

            var duck = zone.Zone.EndsWith(".duckdns.org", StringComparison.OrdinalIgnoreCase);
            foreach (var record in view.Records.Where(r => r.Type == "A" && r.Values.Count == 1 && pending.Contains(r.Values[0])
                && (r.Owner == DnsRecordOwner.Rigging || (duck && r.Name == "@"))))
            {
                var change = await dns.SaveAsync(zone.Host.Id, record.FullName, address.ToString(), actor, ct);
                (change.State is DnsStates.Applied or DnsStates.Unchanged ? updated : failed).Add(record.FullName);
            }
        }

        return (updated, failed);
    }

    /// <summary>This network's public IPv4 address, or why it can't be read.</summary>
    private async Task<(IPAddress? Address, string? Problem)> ReadAddressAsync(DynamicDnsSettings settings, CancellationToken ct)
    {
        string? text;
        string where;
        if (settings.Source == WanSource.Router)
        {
            where = "The router";
            var view = await network.GetAsync(null, ct);
            text = view.Overview?.Router?.PublicIp;
            if (text is null)
            {
                return (null, view.Problem ?? "The router didn't say its public IP.");
            }
        }
        else
        {
            where = "The address service";
            if (settings.Problem() is { } problem)
            {
                return (null, problem);
            }

            try
            {
                text = await EchoAsync(new Uri(settings.EchoUrl!), ct);
            }
            catch (Exception exception) when (exception is HttpRequestException or IOException
                || (exception is TaskCanceledException && !ct.IsCancellationRequested))
            {
                return (null, AlertNetwork.IsBlockedAddress(exception)
                    ? "The address service is on a local or private address, which can't tell your public IP."
                    : $"{new Uri(settings.EchoUrl!).Host} couldn't be reached.");
            }

            if (text is null)
            {
                return (null, $"{new Uri(settings.EchoUrl!).Host} didn't answer with an address.");
            }
        }

        if (!IPAddress.TryParse(text.Trim(), out var address) || address.AddressFamily != AddressFamily.InterNetwork
            || address.ToString() != text.Trim())
        {
            return (null, $"{where} answered with something that isn't an IPv4 address.");
        }

        return IsPublic(address)
            ? (address, null)
            : (null, $"{where} says your public IP is {address}, which is a private or carrier-grade NAT address: "
                + "the internet can't reach it, so Rigging left your records alone.");
    }

    private async Task<string?> EchoAsync(Uri url, CancellationToken ct)
    {
        using var client = http.CreateClient(AlertNetwork.Client);
        using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        await using var body = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[MaxEchoBytes + 1];
        var read = 0;
        while (read < buffer.Length && await body.ReadAsync(buffer.AsMemory(read), ct) is var n and > 0)
        {
            read += n;
        }

        return read > MaxEchoBytes ? null : Encoding.ASCII.GetString(buffer, 0, read);
    }

    /// <summary>A public unicast IPv4 address: not private, CGNAT, loopback, link-local or multicast.</summary>
    internal static bool IsPublic(IPAddress address) => AlertNetwork.IsAllowed(address, allowLan: false);

    private static async Task<State> ReadStateAsync(RiggingDb db, CancellationToken ct)
    {
        var stored = await db.Settings.AsNoTracking().Where(s => s.Key == StateKey).Select(s => s.Value).FirstOrDefaultAsync(ct);
        try
        {
            return stored is null ? new([], false) : JsonSerializer.Deserialize<State>(stored) ?? new([], false);
        }
        catch (JsonException)
        {
            return new([], false);
        }
    }

    // Saves the audit entries added before it too.
    private async Task WriteStateAsync(RiggingDb db, State state, CancellationToken ct)
    {
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == StateKey, ct);
        if (row is null)
        {
            row = new Setting { Key = StateKey };
            db.Settings.Add(row);
        }

        row.Value = JsonSerializer.Serialize(state);
        row.UpdatedAt = time.GetUtcNow();
        await db.SaveChangesAsync(CancellationToken.None);
    }

    public override void Dispose()
    {
        _one.Dispose();
        base.Dispose();
    }

    [LoggerMessage(LogLevel.Warning, "Dynamic DNS check failed: {Error}")]
    private static partial void LogFailed(ILogger logger, string error);
}
