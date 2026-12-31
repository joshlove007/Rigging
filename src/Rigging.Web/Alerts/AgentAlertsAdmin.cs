using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;

namespace Rigging.Web.Alerts;

/// <summary>One host, for the agent alerts list.</summary>
public sealed record AgentAlertHost(string Id, string Name);

/// <summary>
/// Each host agent's own alert target (FEAT-008, docs/design-host-control.md A.4), set from the Alerts page. The agent
/// keeps the target and sends the alerts itself; this only passes what an admin typed, with its secrets sealed to that
/// agent's key. Saving or removing a target is a tier-0 change, so it asks to confirm it's you; testing, confirming the
/// test code and cancelling a waiting change don't. Every change is audited (channel only, never a secret).
/// </summary>
internal sealed class AgentAlertsAdmin(IServiceScopeFactory scopes, AgentConnections agents, IConfirmCheck confirm, TimeProvider time)
{
    public const string ConfirmFirst = "Confirm it's you first.";
    private const string UpdateAgent = "Update this host's agent to give it its own alerts.";

    /// <summary>The hosts, by name.</summary>
    public async Task<IReadOnlyList<AgentAlertHost>> HostsAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var hosts = await db.Hosts.AsNoTracking().Where(h => !h.Removed).Select(h => new { h.Id, h.Name }).ToListAsync(ct);
        return [.. hosts.OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase).Select(h => new AgentAlertHost(h.Id, h.Name))];
    }

    /// <summary>A host's alert target as its agent reports it, or why it can't be read.</summary>
    public async Task<(AgentAlertsView? View, string? Problem)> GetAsync(string hostId, CancellationToken ct)
    {
        try
        {
            return (await agents.AskAsync<AgentAlertsView>(hostId, AgentOps.AlertsGet, null, ct), null);
        }
        catch (AgentCallException e)
        {
            return (null, e.Code == ChannelErrors.OpNotAllowed ? UpdateAgent : AgentMessages.Describe(e.Code));
        }
    }

    /// <summary>Saves a new target as a pending change. <paramref name="secrets"/> are sealed here and never kept.</summary>
    public async Task<AgentAlertReply> SaveAsync(
        string hostId, string channel, IReadOnlyDictionary<string, string> values, IReadOnlyDictionary<string, string> secrets,
        Actor actor, string? sessionId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (!await confirm.AllowsAsync(sessionId, ConfirmGroup.HostAlerts, ct))
        {
            return new(false, ConfirmFirst);
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var host = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId && !h.Removed)
            .Select(h => new { h.Id, h.Name, h.AgentSealingKey }).FirstOrDefaultAsync(ct);
        if (host is null)
        {
            return new(false, "There's no such host.");
        }

        var boxes = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (field, secret) in secrets)
        {
            if (string.IsNullOrEmpty(secret))
            {
                continue;
            }

            const string cantSeal = "This host's agent can't receive secrets from the UI. Update it and pair it again.";
            if (host.AgentSealingKey is not { } key || !SealedSecrets.IsSupported)
            {
                return new(false, cantSeal);
            }

            try
            {
                boxes[field] = SealedSecrets.Seal(key, secret.Trim(), AgentAlertSaveArgs.SecretContext(hostId, channel, field));
            }
            catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException)
            {
                return new(false, cantSeal);
            }
        }

        return await ChangeAsync(db, host.Id, host.Name, AgentOps.AlertsSave, new AgentAlertSaveArgs(channel, values, boxes),
            $"agent alerts to {channel}", actor, ct);
    }

    /// <summary>Asks the agent to send a test alert with a code.</summary>
    public Task<AgentAlertReply> TestAsync(string hostId, Actor actor, CancellationToken ct) =>
        ChangeAsync(hostId, AgentOps.AlertsTest, null, "agent alerts test", actor, ct);

    /// <summary>The test alert's code, as typed. Never audited.</summary>
    public Task<AgentAlertReply> ConfirmAsync(string hostId, string code, Actor actor, CancellationToken ct) =>
        string.IsNullOrWhiteSpace(code) || code.Length > 32
            ? Task.FromResult(new AgentAlertReply(false, "Type the code from the test alert."))
            : ChangeAsync(hostId, AgentOps.AlertsConfirm, new AgentAlertConfirmArgs(code.Trim()), "agent alerts confirm", actor, ct);

    /// <summary>Asks to remove the target: 15 minutes, with a warning to it.</summary>
    public async Task<AgentAlertReply> RemoveAsync(string hostId, Actor actor, string? sessionId, CancellationToken ct) =>
        !await confirm.AllowsAsync(sessionId, ConfirmGroup.HostAlerts, ct)
            ? new AgentAlertReply(false, ConfirmFirst)
            : await ChangeAsync(hostId, AgentOps.AlertsRemove, null, "agent alerts remove", actor, ct);

    /// <summary>Drops a waiting change at once.</summary>
    public Task<AgentAlertReply> CancelAsync(string hostId, Actor actor, CancellationToken ct) =>
        ChangeAsync(hostId, AgentOps.AlertsCancel, null, "agent alerts cancel", actor, ct);

    private async Task<AgentAlertReply> ChangeAsync(string hostId, string op, object? args, string what, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var host = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId && !h.Removed).Select(h => new { h.Id, h.Name }).FirstOrDefaultAsync(ct);
        return host is null ? new(false, "There's no such host.") : await ChangeAsync(db, host.Id, host.Name, op, args, what, actor, ct);
    }

    private async Task<AgentAlertReply> ChangeAsync(
        RiggingDb db, string hostId, string hostName, string op, object? args, string what, Actor actor, CancellationToken ct)
    {
        AgentAlertReply reply;
        try
        {
            reply = await agents.AskAsync<AgentAlertReply>(hostId, op, args, ct, TimeSpan.FromSeconds(60));
        }
        catch (AgentCallException e)
        {
            reply = new(false, e.Code == ChannelErrors.OpNotAllowed ? UpdateAgent : AgentMessages.Describe(e.Code));
        }

        AgentAudit.Add(db, time, actor.Name, op, $"{AgentAudit.Agent(hostName, hostId)}: {what}: {(reply.Ok ? "done" : "refused")}", actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
        return reply;
    }
}
