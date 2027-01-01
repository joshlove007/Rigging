using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Data;
using Rigging.Web.Logbook;

namespace Rigging.Web.Agents;

/// <summary>
/// <c>POST /agent/v1/pair</c> (anonymous, rate-limited): the agent trades a one-time code and its public keys for a
/// host id and the control plane's public key (docs/design.md §4.1). Errors are short codes and never echo the input.
/// </summary>
internal static class PairEndpoint
{
    private const int MaxBodyBytes = 16 * 1024;

    public static async Task<IResult> HandleAsync(
        HttpContext http,
        RiggingDb db,
        PairingCodes codes,
        ControlPlaneKey key,
        AgentConnections connections,
        HostLocks locks,
        HostChanges changes,
        TimeProvider time,
        CancellationToken ct)
    {
        var address = http.Connection.RemoteIpAddress?.ToString();
        var request = await ReadAsync(http.Request, ct);
        if (request is null)
        {
            await codes.RefuseAsync(db, "bad-request", null, address, ct);
            return Error("invalid-request");
        }

        // The host this pairing changes, taken from the code before redeeming it (a code's host never changes), so
        // the database change and the new pin are published under the host's lock: two re-pairs, or a re-pair and a
        // removal, can't interleave and leave the database and the pinned key disagreeing.
        var newHostId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(10));
        var lockId = await PairingCodes.TargetHostIdAsync(db, request.Code, ct) ?? newHostId;

        // A new host, or the replacement made when the code's host was removed meanwhile, gets newHostId; its lock is
        // held too, so a removal of that host can't revoke it between the commit and the pin. Nobody else knows the
        // id yet, so taking its lock first can't wait on anyone.
        using var newHostLock = await locks.AcquireAsync(newHostId, ct);
        using var hostLock = lockId == newHostId ? null : await locks.AcquireAsync(lockId, ct);

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var (code, refusal) = await codes.RedeemAsync(db, request.Code, address, ct);
        if (code is null)
        {
            await transaction.CommitAsync(ct);
            return Error(refusal is "unknown" or "wrong-secret" ? "invalid-code" : "code-not-usable");
        }

        var now = time.GetUtcNow();
        var host = code.HostId is null || code.HostId != lockId ? null : await db.Hosts.FindAsync([code.HostId], ct);
        if (host is { Removed: true })
        {
            host = null;
        }

        var replaced = host is not null;
        if (host is null)
        {
            // Another host took the name after the code was made; the code is used up and the admin makes a new one.
            if (await db.Hosts.AnyAsync(h => h.Name == code.HostName && !h.Removed, ct))
            {
                await codes.RefuseAsync(db, "name-taken", code.HostName, address, ct);
                await transaction.CommitAsync(ct);
                return Error("code-not-usable");
            }

            host = new AgentHost
            {
                Id = newHostId,
                Name = code.HostName,
                AgentSigningKey = "",
                Fingerprint = "",
            };
            db.Hosts.Add(host);
        }

        host.AgentSigningKey = request.AgentSigningKey;
        host.AgentSealingKey = request.AgentSealingKey;
        host.Fingerprint = Fingerprint.Compute(key.PublicKey, request.AgentSigningKey, request.AgentSealingKey, host.Id);
        host.AgentVersion = request.AgentVersion;
        host.PairedAt = now;
        AgentAudit.Add(db, time, AgentAudit.Agent(host.Name, host.Id), "host.paired",
            // The key's fingerprint is recorded here: a later pairing replaces the host's.
            $"{(replaced ? "re-paired; the old key is replaced" : "new host")}{LogbookAuditEvents.PairedFingerprint}{host.Fingerprint}", address);
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);

        connections.Repin(host.Id, host.AgentSigningKey);
        changes.Notify();

        return Results.Ok(new PairResponse(host.Id, key.PublicKey, host.Fingerprint));
    }

    /// <summary>The request when it's well-formed and its keys are valid, otherwise null.</summary>
    private static async Task<PairRequest?> ReadAsync(HttpRequest http, CancellationToken ct)
    {
        if (http.ContentLength is > MaxBodyBytes)
        {
            return null;
        }

        using var buffer = new MemoryStream();
        var chunk = new byte[4096];
        int read;
        while ((read = await http.Body.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + read > MaxBodyBytes)
            {
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        PairRequest? request;
        try
        {
            request = JsonSerializer.Deserialize<PairRequest>(buffer.ToArray(), RiggingJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }

        return request is { Code.Length: > 0 and <= 32, AgentVersion: not null }
            && AgentSocketEndpoint.VersionPattern().IsMatch(request.AgentVersion)
            && PeerKey.IsValid(request.AgentSigningKey)
            && (request.AgentSealingKey is null || SealingKeys.IsValid(request.AgentSealingKey))
                ? request
                : null;
    }

    private static IResult Error(string code) => Results.BadRequest(new { error = code });
}
