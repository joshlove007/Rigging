using System.Text.Json;
using Rigging.Agent.Approvals;
using Rigging.Contracts;

namespace Rigging.Agent.Dns;

/// <summary>What one <c>dns.upsert</c> plan writes. <see cref="Previous"/> is what undo puts back.</summary>
internal sealed record DnsPlan(string Zone, string Name, string Type, string Target, int Ttl, DnsPrevious? Previous = null);

internal sealed record DnsPrevious(string Target, long Ttl, string Code);

/// <summary>
/// <c>dns.upsert</c> and its undo. A request only records a plan; the record is written by
/// <c>plans approve</c> on the host. Rigging changes only records it wrote: the record's <c>rigging</c> metadata names
/// an approved plan on this host, and its value is still the one that plan wrote.
/// </summary>
internal sealed class DnsPlans(DnsSettings? settings, string? problem, AzureDnsClient? azure, PlanStore store)
    : IPlanHandler, IDisposable
{
    public string Op => AgentOps.DnsUpsert;

    public static DnsPlans FromEnvironment(PlanStore store, TimeProvider time)
    {
        var (settings, problem) = DnsSettings.Read(Environment.GetEnvironmentVariable);
        var azure = settings is null ? null : new AzureDnsClient(settings, AzureDnsClient.CreateHttpClient(), time);
        return new DnsPlans(settings, problem, azure, store);
    }

    public void Dispose() => azure?.Dispose();

    public DnsStatus Status() =>
        new([.. store.List().Where(p => p.Op == Op).Reverse().Take(20).Select(p => ToRequest(p, Read(p)))]);

    /// <summary>Checks the request and records it for approval. Nothing is written to Azure.</summary>
    public async Task<DnsRequest> RequestAsync(DnsUpsertArgs args, CancellationToken ct)
    {
        DnsRequest Refused(string message) =>
            new(null, args.Name, "", args.Target, "refused", message, default);

        if (settings is null || azure is null)
        {
            return Refused(problem!);
        }

        try
        {
            var name = DnsNames.Relative(args.Name, settings.Zone);
            var (type, target) = DnsNames.Target(args.Target);
            var plan = new DnsPlan(settings.Zone, name, type, target, settings.Ttl);
            if (target == Fqdn(plan))
            {
                return Refused("A record can't point at itself.");
            }

            var current = await CurrentAsync(plan, ct);
            if (current is not null && current.Target == target && current.Ttl == plan.Ttl)
            {
                var owner = store.Get(current.Tag!)!;
                return ToRequest(owner, Read(owner)) with { State = PlanStates.Applied, Message = "Already in place." };
            }

            return store.Add(Op, JsonSerializer.SerializeToElement(plan, RiggingJson.Options)) is { } added
                ? ToRequest(added, plan)
                : Refused("Too many requests are waiting for approval on this host. Approve or reject some first.");
        }
        catch (PlanException e)
        {
            return Refused(e.Message);
        }
        catch (Exception e) when (e is HttpRequestException or IOException or UnauthorizedAccessException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return Refused("The agent couldn't reach Azure or read its files.");
        }
    }

    public async Task<PreparedPlan> PrepareAsync(HostPlan plan, bool undo, CancellationToken ct)
    {
        if (settings is null || azure is null)
        {
            throw new PlanException(problem!);
        }

        // Only exactly what a request would have recorded is run, and only in the zone configured now.
        var record = Read(plan);
        if (record is null || record.Zone != settings.Zone
            || DnsNames.Relative($"{record.Name}.{record.Zone}", settings.Zone) != record.Name
            || DnsNames.Target(record.Target) != (record.Type, record.Target))
        {
            throw new PlanException($"This plan isn't a valid record in the zone {settings.Zone}.");
        }

        var (name, type) = (record.Name, record.Type);
        string[] lines =
        [
            $"  zone:   {settings.Zone} (resource group {settings.ResourceGroup})",
            $"  name:   {Fqdn(record)}",
            $"  type:   {type}",
            $"  target: {record.Target}",
            $"  TTL:    {record.Ttl}",
        ];

        if (undo)
        {
            var written = await azure.GetAsync(type, name, ct);
            if (written is null)
            {
                return new(["Already gone from Azure:", .. lines], plan.Payload, _ => Task.CompletedTask);
            }

            if (written.Tag != plan.Code || written.Target != record.Target || written.Ttl != record.Ttl)
            {
                throw new PlanException($"{Fqdn(record)} isn't the record this plan wrote any more, so it's left alone.");
            }

            return record.Previous is { } previous
                ? new([$"Put this record back to {previous.Target}:", .. lines], plan.Payload,
                    c => azure.PutAsync(type, name, previous.Target, previous.Ttl, previous.Code, written.ETag, c))
                : new(["Delete this record:", .. lines], plan.Payload, c => azure.DeleteAsync(type, name, written.ETag, c));
        }

        // The write is conditional on what's read here: the name still free, or the same ETag.
        var current = await CurrentAsync(record, ct);
        var approved = record with
        {
            Previous = current is null ? null : new DnsPrevious(current.Target!, current.Ttl, current.Tag!),
        };
        return new(
            [current is null ? "Create this record:" : $"Replace Rigging's record that points at {current.Target}:", .. lines],
            JsonSerializer.SerializeToElement(approved, RiggingJson.Options),
            c => azure.PutAsync(type, name, record.Target, record.Ttl, plan.Code, current?.ETag, c));
    }

    /// <summary>The record there now, if Rigging may write over it (null when the name is free).</summary>
    /// <exception cref="PlanException">Something there isn't Rigging's to change.</exception>
    private async Task<RecordSet?> CurrentAsync(DnsPlan record, CancellationToken ct)
    {
        var other = record.Type == "A" ? "CNAME" : "A";
        if (await azure!.GetAsync(other, record.Name, ct) is not null)
        {
            throw new PlanException($"{Fqdn(record)} already has a {other} record.");
        }

        var current = await azure.GetAsync(record.Type, record.Name, ct);
        if (current is null)
        {
            return null;
        }

        var owner = current.Tag is null ? null : store.Get(current.Tag);
        return owner is { State: PlanStates.Applied or PlanStates.Approved or PlanStates.Failed }
            && owner.Op == Op && Read(owner) is { } wrote
            && (wrote.Zone, wrote.Name, wrote.Type, wrote.Target) == (record.Zone, record.Name, record.Type, current.Target)
            && wrote.Ttl == current.Ttl
                ? current
                : throw new PlanException(
                    $"{Fqdn(record)} already has a {record.Type} record that Rigging didn't create (or that was changed since), so it won't be overwritten.");
    }

    private static string Fqdn(DnsPlan plan) => $"{plan.Name}.{plan.Zone}";

    private static DnsPlan? Read(HostPlan plan)
    {
        try
        {
            return plan.Payload.Deserialize<DnsPlan>(RiggingJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static DnsRequest ToRequest(HostPlan plan, DnsPlan? record) =>
        new(plan.Code, record is null ? "" : Fqdn(record), record?.Type ?? "", record?.Target ?? "", plan.State, plan.Message,
            plan.CreatedAt);
}
