using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent.Settings;
using Rigging.Contracts;

namespace Rigging.Agent.Dns;

/// <summary>
/// The DNS ops on the configured zones (several Azure DNS connections may each have some). Rigging writes A and CNAME
/// records and marks each with a hash of exactly what it wrote (the <c>rigging</c> metadata); it changes or deletes only
/// records whose mark still matches.
/// </summary>
internal sealed partial class DnsRecords(AgentSettings settings, string stateDirectory, HttpMessageHandler handler, TimeProvider time)
    : IDisposable
{
    private const int MaxRecords = 5000;

    private static readonly TimeSpan WriteLimit = TimeSpan.FromSeconds(60);

    /// <summary>More connections than the first one.</summary>
    internal ConnectionStore? Connections { get; init; }

    public void Dispose() => handler.Dispose();

    public static HttpMessageHandler CreateHandler() => new SocketsHttpHandler { AllowAutoRedirect = false };

    /// <summary>The mark on a record Rigging wrote.</summary>
    internal static string Mark(string zone, string type, string name, string target, long ttl) =>
        "v2:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
            string.Create(CultureInfo.InvariantCulture, $"{zone}\n{type}\n{name}\n{target}\n{ttl}"))))[..32];

    private IReadOnlyList<DnsSettings> Zones() =>
        Connections?.Zones() ?? (settings.Dns().Settings is { } only ? [only] : []);

    /// <summary>The zone asked for, or else the longest zone the name ends in (a bare label goes to the first).</summary>
    private (DnsSettings? Zone, string Problem) Pick(string? zone, string? name)
    {
        var zones = Zones();
        if (zones.Count == 0)
        {
            return (null, settings.Dns().View.Problem ?? "Azure DNS isn't set up on this host's agent.");
        }

        if (zone is not null)
        {
            var wanted = zone.Trim().TrimEnd('.').ToLowerInvariant();
            return (zones.FirstOrDefault(z => z.Zone == wanted), $"Rigging doesn't manage the zone {wanted}.");
        }

        var value = (name ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        var match = zones.Where(z => value == z.Zone || value.EndsWith("." + z.Zone, StringComparison.Ordinal))
            .MaxBy(z => z.Zone.Length);
        return (match ?? (zones.Count == 1 || !value.Contains('.', StringComparison.Ordinal) ? zones[0] : null),
            $"That name is outside the zones {string.Join(", ", zones.Select(z => z.Zone))}.");
    }

    public Task<DnsZone> ListAsync(CancellationToken ct) => ListAsync(new DnsListArgs(), ct);

    public async Task<DnsZone> ListAsync(DnsListArgs args, CancellationToken ct)
    {
        var all = Zones().Select(z => z.Zone).ToList();
        var (dns, problem) = Pick(args.Zone, null);
        if (dns is null)
        {
            return new(args.Zone ?? settings.Dns().View.Zone.Value, [], problem, all);
        }

        if (args.ZonesOnly)
        {
            return new(dns.Zone, [], null, all);
        }

        try
        {
            using var azure = Client(dns);
            var records = new List<DnsRecordInfo>();
            await foreach (var record in azure.ListAsync(ct))
            {
                var values = record.Values;
                var owner = record.Tag is null ? DnsRecordOwner.Other
                    : values.Count == 1 && record.Type is "A" or "CNAME"
                        && Owns(dns.Zone, record.Type, record.Name, values[0], record.Ttl, record.Tag)
                        ? DnsRecordOwner.Rigging
                        : DnsRecordOwner.RiggingChangedElsewhere;
                records.Add(new(record.Name, record.Type, values, record.Ttl, owner,
                    record.Name == "@" ? dns.Zone : $"{record.Name}.{dns.Zone}"));
                if (records.Count >= MaxRecords)
                {
                    break;
                }
            }

            return new(dns.Zone, [.. records.OrderBy(r => r.Name, StringComparer.Ordinal).ThenBy(r => r.Type, StringComparer.Ordinal)],
                null, all);
        }
        catch (Exception e) when (IsAzureFailure(e, ct))
        {
            return new(dns.Zone, [], Describe(e), all);
        }
    }

    public async Task<DnsChange> UpsertAsync(DnsUpsertArgs args, CancellationToken ct)
    {
        var (dns, problem) = Pick(args.Zone, args.Name);
        DnsChange Refused(string message) => new(DnsStates.Refused, args.Name, "", args.Target, message);
        if (dns is null)
        {
            return Refused(problem);
        }

        var wrote = false;
        try
        {
            var name = DnsNames.Relative(args.Name, dns.Zone);
            var (type, target) = DnsNames.Target(args.Target);
            var fqdn = $"{name}.{dns.Zone}";
            if (target == fqdn)
            {
                return Refused("A record can't point at itself.");
            }

            using var azure = Client(dns);
            var otherType = type == "A" ? "CNAME" : "A";
            var other = await OwnedAsync(azure, dns.Zone, otherType, name, ct);
            var current = await OwnedAsync(azure, dns.Zone, type, name, ct);
            if (other is null && current is not null && current.Target == target && current.Ttl == dns.Ttl)
            {
                return new(DnsStates.Unchanged, fqdn, type, target, "Already in place.");
            }

            if (args.CreateOnly && (other ?? current) is { } there)
            {
                return Refused($"{fqdn} already has a record, pointing at {there.Target}. Change it on the DNS page.");
            }

            // Once writing starts it finishes, even if the request is cancelled or the connection drops.
            using var writing = new CancellationTokenSource(WriteLimit);
            var write = writing.Token;
            wrote = true;

            // A name has either an A or a CNAME, so changing kind removes Rigging's old one first.
            if (other is not null)
            {
                await azure.DeleteAsync(otherType, name, other.ETag, write);
            }

            try
            {
                await azure.PutAsync(type, name, target, dns.Ttl, Mark(dns.Zone, type, name, target, dns.Ttl), current?.ETag, write);
            }
            catch (Exception e) when (other is not null && IsAzureFailure(e, CancellationToken.None))
            {
                // On its own clock: the new record may have failed by running out of time.
                using var restoring = new CancellationTokenSource(WriteLimit);
                try
                {
                    await azure.PutAsync(otherType, name, other.Target!, other.Ttl,
                        Mark(dns.Zone, otherType, name, other.Target!, other.Ttl), null, restoring.Token);
                }
                catch (Exception again) when (IsAzureFailure(again, CancellationToken.None))
                {
                    // An unconfirmed first write stays unconfirmed: the restore may fail because that record is there.
                    throw new AgentRefusal(
                        $"The new record failed, and putting the old {otherType} record for {fqdn} (to {other.Target}) back failed too. Check the zone.",
                        Lost(e) ? e : again);
                }

                throw;
            }

            return new(DnsStates.Applied, fqdn, type, target, current is null && other is null ? "Created." : "Updated.");
        }
        // A write that ran out of time is reported even when the request is already gone, so it's logged.
        catch (Exception e) when (IsAzureFailure(e, CancellationToken.None))
        {
            return wrote && Lost(e) ? Refused(Unconfirmed) with { State = DnsStates.Unknown } : Refused(Describe(e));
        }
    }

    public async Task<DnsChange> DeleteAsync(DnsDeleteArgs args, CancellationToken ct)
    {
        var (dns, problem) = Pick(args.Zone, args.Name);
        DnsChange Refused(string message) => new(DnsStates.Refused, args.Name, args.Type, "", message);
        if (dns is null)
        {
            return Refused(problem);
        }

        if (args.Type is not ("A" or "CNAME"))
        {
            return Refused("Rigging only changes A and CNAME records.");
        }

        var wrote = false;
        try
        {
            var name = DnsNames.Relative(args.Name, dns.Zone);
            var fqdn = $"{name}.{dns.Zone}";
            using var azure = Client(dns);
            if (await OwnedAsync(azure, dns.Zone, args.Type, name, ct) is not { } current)
            {
                return new(DnsStates.Unchanged, fqdn, args.Type, "", "Already gone.");
            }

            using var writing = new CancellationTokenSource(WriteLimit);
            wrote = true;
            await azure.DeleteAsync(args.Type, name, current.ETag, writing.Token);
            return new(DnsStates.Applied, fqdn, args.Type, current.Target!, "Deleted.");
        }
        catch (Exception e) when (IsAzureFailure(e, CancellationToken.None))
        {
            return wrote && Lost(e) ? Refused(Unconfirmed) with { State = DnsStates.Unknown } : Refused(Describe(e));
        }
    }

    /// <summary>Signs in and reads the zone with these settings.</summary>
    public async Task<(bool Ok, string Message)> TestAsync(DnsSettings dns, CancellationToken ct)
    {
        try
        {
            using var azure = Client(dns);
            var count = await azure.CountRecordSetsAsync(ct);
            return (true, $"Connected to the zone {dns.Zone} ({count} record sets). Writing also needs the DNS Zone Contributor role on it.");
        }
        catch (Exception e) when (IsAzureFailure(e, ct))
        {
            return (false, Describe(e));
        }
    }

    /// <summary>The record there now, or null when the name is free.</summary>
    /// <exception cref="AgentRefusal">Something there isn't Rigging's to change.</exception>
    private async Task<RecordSet?> OwnedAsync(AzureDnsClient azure, string zone, string type, string name, CancellationToken ct)
    {
        var current = await azure.GetAsync(type, name, ct);
        if (current is null)
        {
            return null;
        }

        return current is { Target: { } target, Tag: { } tag } && Owns(zone, type, name, target, current.Ttl, tag)
            ? current
            : throw new AgentRefusal(
                $"{name}.{zone} already has a {type} record that Rigging didn't create (or that was changed since), so it's left alone.");
    }

    private bool Owns(string zone, string type, string name, string target, long ttl, string tag) =>
        tag == Mark(zone, type, name, target, ttl) || LegacyOwns(zone, type, name, target, ttl, tag);

    /// <summary>Records written before marks were hashes carry the code of an applied plan in <c>plans/</c>.</summary>
    private bool LegacyOwns(string zone, string type, string name, string target, long ttl, string tag)
    {
        if (!PlanCode().IsMatch(tag))
        {
            return false;
        }

        try
        {
            using var plan = JsonDocument.Parse(File.ReadAllText(Path.Combine(stateDirectory, "plans", tag + ".json")));
            var root = plan.RootElement;
            var payload = root.GetProperty("payload");
            return root.GetProperty("state").GetString() is "applied" or "approved" or "failed"
                && payload.GetProperty("zone").GetString() == zone && payload.GetProperty("name").GetString() == name
                && payload.GetProperty("type").GetString() == type && payload.GetProperty("target").GetString() == target
                && payload.GetProperty("ttl").GetInt64() == ttl;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException
            or KeyNotFoundException or InvalidOperationException or FormatException)
        {
            return false;
        }
    }

    private AzureDnsClient Client(DnsSettings dns) =>
        new(dns, AzureDnsClient.CreateHttpClient(handler), time);

    private static bool IsAzureFailure(Exception e, CancellationToken ct) =>
        e is AgentRefusal or HttpRequestException or IOException or UnauthorizedAccessException
        || (e is OperationCanceledException && !ct.IsCancellationRequested);

    private const string Unconfirmed = "Azure didn't confirm the write, so it may or may not have been made. Check the zone.";

    // No answer, or a server error: unlike a refusal, the write may have happened.
    private static bool Lost(Exception? e) =>
        e is HttpRequestException or IOException or OperationCanceledException || (e is AgentRefusal && Lost(e.InnerException));

    private static string Describe(Exception e) =>
        e is AgentRefusal ? e.Message : "The agent couldn't reach Azure or read its files.";

    [GeneratedRegex(@"^[0-9A-F]{4}-[0-9A-F]{4}\z")]
    private static partial Regex PlanCode();
}
