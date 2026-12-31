using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;

namespace Rigging.Web.Connections;

/// <summary>What showing a recovery key gave: the key to show once, or why not.</summary>
public sealed record RecoveryKeyReply(bool Ok, string Message, string? Key = null)
{
    // A record would print the key; keep it out of log lines.
    public override string ToString() => $"RecoveryKeyReply {{ Ok = {Ok} }}";
}

/// <summary>
/// Shows an agent's secret-store recovery key to an admin, once, replaces it, and unlocks a locked store with it. Each
/// of those needs the admin's session to have confirmed it's them just now (<see cref="StepUp"/>). The agent seals the
/// key to a key made here for that one answer; it's opened in memory to be shown and never stored, logged or audited.
/// Once the admin says they saved it, the agent forgets it.
/// </summary>
internal sealed class RecoveryKeys(
    IServiceScopeFactory scopes, AgentConnections agents, InventoryRefresh inventory, StepUp stepUp, TimeProvider time)
{
    private const string ConfirmFirst = "Confirm it's you first: Rigging asks again before anything is done with a recovery key.";

    /// <summary>The waiting recovery key, for the admin of <paramref name="sessionId"/> to save.</summary>
    public Task<RecoveryKeyReply> ShowAsync(string hostId, Actor actor, string? sessionId, CancellationToken ct) =>
        ReceiveAsync(hostId, actor, sessionId, replace: false, ct);

    /// <summary>A new recovery key in place of the old one, which stops working, shown once like the first.</summary>
    public Task<RecoveryKeyReply> ReplaceAsync(string hostId, Actor actor, string? sessionId, CancellationToken ct) =>
        ReceiveAsync(hostId, actor, sessionId, replace: true, ct);

    private async Task<RecoveryKeyReply> ReceiveAsync(string hostId, Actor actor, string? sessionId, bool replace, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (!stepUp.IsFresh(sessionId))
        {
            return new(false, ConfirmFirst);
        }

        if (!SealedSecrets.IsSupported)
        {
            return new(false, "Rigging can't receive the recovery key on this server.");
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var host = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId && !h.Removed).Select(h => new { h.Id, h.Name }).FirstOrDefaultAsync(ct);
        if (host is null)
        {
            return new(false, "There's no such host.");
        }

        AgentAudit.Add(db, time, actor.Name, replace ? "store.recovery.replace" : "store.recovery.show",
            AgentAudit.Agent(host.Name, host.Id), actor.Address);
        await db.SaveChangesAsync(ct);
        using var receiver = X25519DiffieHellman.GenerateKey();
        try
        {
            StoreRecoveryResult result;
            try
            {
                result = await agents.AskAsync<StoreRecoveryResult>(hostId, AgentOps.StoreRecovery,
                    new StoreRecoveryArgs(Convert.ToBase64String(receiver.ExportSubjectPublicKeyInfo()), Replace: replace), ct);
            }
            catch (AgentCallException e)
            {
                return new(false, AgentMessages.Describe(e.Code));
            }

            // An older agent doesn't know Replace and would hand over the key it already had as if it were new.
            if (replace && result.Ok && !result.Replaced)
            {
                return new(false, "Update this host's agent to replace its recovery key.");
            }

            if (!result.Ok || result.SealedKey is not { } box)
            {
                return new(false, result.Message);
            }

            try
            {
                return new(true, result.Message, SealedSecrets.Open(receiver.ExportPkcs8PrivateKeyPem(), box, StoreRecoveryArgs.SecretContext(hostId)));
            }
            catch (CryptographicException)
            {
                // A replaced key still waits on the agent, so Show recovery key gets it.
                return new(false, replace
                    ? "The new recovery key didn't arrive intact. Click Show recovery key to get it."
                    : "The recovery key didn't arrive intact. Try again.");
            }
        }
        finally
        {
            // Whatever came back, a replace may have changed the key, so the host's page must learn it's waiting. In
            // the background: the new key is shown at once and can't be lost to a slow or failed refresh.
            if (replace)
            {
                _ = RefreshQuietlyAsync(hostId);
            }
        }
    }

    private async Task RefreshQuietlyAsync(string hostId)
    {
        try
        {
            await inventory.RefreshNowAsync(hostId, CancellationToken.None);
        }
        catch (Exception)
        {
            // The regular refresh picks it up instead.
        }
    }

    /// <summary>
    /// Unlocks a host's locked secret store with its recovery key, as typed. The key is sealed to the agent's key, as
    /// every secret for an agent is, and never stored or logged here.
    /// </summary>
    public async Task<ServiceResult> UnlockAsync(string hostId, string recoveryKey, Actor actor, string? sessionId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (!stepUp.IsFresh(sessionId))
        {
            return new(false, ConfirmFirst);
        }

        if (string.IsNullOrWhiteSpace(recoveryKey) || recoveryKey.Length > 200)
        {
            return new(false, "Enter the recovery key.");
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var host = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId && !h.Removed)
            .Select(h => new { h.Id, h.Name, h.AgentSealingKey }).FirstOrDefaultAsync(ct);
        if (host is null)
        {
            return new(false, "There's no such host.");
        }

        if (host.AgentSealingKey is not { } sealingKey || !SealedSecrets.IsSupported)
        {
            return new(false, "This host's agent can't receive secrets from the UI. Update it and pair it again.");
        }

        string box;
        try
        {
            box = SealedSecrets.Seal(sealingKey, recoveryKey.Trim(), StoreRecoveryArgs.UnlockContext(hostId));
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException)
        {
            return new(false, "This host's agent can't receive secrets from the UI. Update it and pair it again.");
        }

        AgentAudit.Add(db, time, actor.Name, "store.recovery.unlock", AgentAudit.Agent(host.Name, host.Id), actor.Address);
        await db.SaveChangesAsync(ct);
        try
        {
            var result = await agents.AskAsync<StoreRecoveryResult>(hostId, AgentOps.StoreRecovery, new StoreRecoveryArgs(SealedRecoveryKey: box), ct);
            if (result.Ok)
            {
                await inventory.RefreshNowAsync(hostId, ct);
            }

            return new(result.Ok, result.Message);
        }
        catch (AgentCallException e)
        {
            return new(false, AgentMessages.Describe(e.Code));
        }
    }

    /// <summary>The admin saved the key: the agent forgets it.</summary>
    /// <param name="shownKey">The key the admin was shown, so the agent forgets only that one; never sent itself.</param>
    public async Task<ServiceResult> SavedAsync(string hostId, Actor actor, string shownKey, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var host = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId && !h.Removed).Select(h => new { h.Id, h.Name }).FirstOrDefaultAsync(ct);
        if (host is null)
        {
            return new(false, "There's no such host.");
        }

        AgentAudit.Add(db, time, actor.Name, "store.recovery.saved", AgentAudit.Agent(host.Name, host.Id), actor.Address);
        await db.SaveChangesAsync(ct);
        try
        {
            var result = await agents.AskAsync<StoreRecoveryResult>(hostId, AgentOps.StoreRecovery, new StoreRecoveryArgs(Saved: true, SavedKey: StoreRecoveryArgs.KeyHash(shownKey)), ct);
            if (result.Ok)
            {
                await inventory.RefreshNowAsync(hostId, ct);
            }

            return new(result.Ok, result.Message);
        }
        catch (AgentCallException e)
        {
            return new(false, AgentMessages.Describe(e.Code));
        }
    }
}
