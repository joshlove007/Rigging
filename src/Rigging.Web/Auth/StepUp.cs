using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Agents;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>How an admin confirms it's them again: their authenticator code, or signing in again at their provider.</summary>
public enum StepUpWay { Code, Provider, None }

/// <summary>The way, and for <see cref="StepUpWay.Provider"/> which provider and the address that starts it.</summary>
public sealed record StepUpNeed(StepUpWay Way, string? ProviderName = null, string? StartUrl = null);

/// <summary>
/// A fresh second factor before the most sensitive actions (a host's secret-store recovery key: show, unlock, replace).
/// An admin with Rigging's authenticator types a new code, checked like a sign-in code: the same throttle, and a code
/// can't be used twice. An admin whose second factor comes from their provider signs in there again, with
/// <c>prompt=login</c> and <c>max_age=0</c>, and the answer must be for the same linked person, signed in just now, with
/// the second factor the provider's rule asks for. Either way the session may do these actions for
/// <see cref="Lifetime"/>. Confirmations live in memory only, so a restart asks again. Codes are never logged or audited.
/// </summary>
internal sealed class StepUp(IServiceScopeFactory scopes, IDataProtectionProvider protection, SignInThrottle throttle, SignInSettings settings, TimeProvider time)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    private const string IntentPurpose = "Rigging.Auth.StepUpIntent";
    private static readonly TimeSpan IntentLifetime = TimeSpan.FromMinutes(10);

    private readonly ConcurrentDictionary<string, DateTimeOffset> _confirmed = new(StringComparer.Ordinal);

    /// <summary>Whether this session confirmed it's the admin within <see cref="Lifetime"/>.</summary>
    public bool IsFresh(string? sessionId) =>
        sessionId is not null && _confirmed.TryGetValue(sessionId, out var at) && time.GetUtcNow() - at < Lifetime;

    /// <summary>How the admin of this session confirms it's them, with where to go back to after a provider sign-in.</summary>
    public async Task<StepUpNeed> HowAsync(string? sessionId, string returnUrl, CancellationToken ct)
    {
        if (sessionId is null)
        {
            return new(StepUpWay.None);
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if (await AdminSessions.ValidateAsync(db, sessionId, slide: false, ct) is not { } valid)
        {
            return new(StepUpWay.None);
        }

        if (valid.Admin.TotpSecretProtected is not null)
        {
            return new(StepUpWay.Code);
        }

        if (valid.Session.SecondFactor == SecondFactors.Provider && ProviderOf(valid.Session) is { Enabled: true } provider)
        {
            var intent = SessionIntents.Make(protection, IntentPurpose, sessionId, IntentLifetime);
            var start = OidcSetup.ChallengePath.Replace("{provider}", Uri.EscapeDataString(provider.Id), StringComparison.Ordinal)
                + $"?stepup={Uri.EscapeDataString(intent)}&returnUrl={Uri.EscapeDataString(SignInPaths.LocalOrHome(returnUrl))}";
            return new(StepUpWay.Provider, provider.Name, start);
        }

        return new(StepUpWay.None);
    }

    /// <summary>
    /// Checks a fresh authenticator code for the session's admin. A code works once, and wrong ones count against the
    /// same limit as at sign-in.
    /// </summary>
    public async Task<bool> ConfirmCodeAsync(string? sessionId, string? code, string? address, CancellationToken ct)
    {
        if (sessionId is null)
        {
            return false;
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if (await AdminSessions.ValidateAsync(db, sessionId, slide: false, ct) is not { } valid)
        {
            return false;
        }

        var admin = valid.Admin;
        if (throttle.StartCode(admin.UserName) is not { } attempt)
        {
            AgentAudit.Add(db, time, $"admin {admin.UserName}", "admin.stepup.failed", "too many wrong codes", address);
            await db.SaveChangesAsync(ct);
            return false;
        }

        byte[]? key = null;
        try
        {
            key = admin.TotpSecretProtected is { } stored
                ? Totp.FromBase32(protection.CreateProtector(SignInFlow.TotpPurpose).Unprotect(stored))
                : null;
        }
        catch (Exception e) when (e is CryptographicException or FormatException)
        {
            key = null;
        }

        try
        {
            var step = key is null ? null : Totp.Match(key, code, time.GetUtcNow(), admin.LastTotpStep);
            var stamp = admin.CredentialStamp;
            // Claimed in one statement, as at sign-in, so the same code can't win twice.
            var claimed = step is not null && await db.Admins
                .Where(a => a.Id == admin.Id && !a.Disabled && a.Status == AdminStatuses.Active && a.CredentialStamp == stamp &&
                            (a.LastTotpStep == null || a.LastTotpStep < step))
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.LastTotpStep, step), ct) == 1;
            AgentAudit.Add(db, time, $"admin {admin.UserName}", claimed ? "admin.stepup" : "admin.stepup.failed",
                claimed ? "with the authenticator" : "wrong code", address);
            await db.SaveChangesAsync(ct);
            if (!claimed)
            {
                return false;
            }

            attempt.Succeeded();
            Confirm(sessionId);
            Framing.FramedSubmit.CodeConfirmed();
            return true;
        }
        finally
        {
            if (key is not null)
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
    }

    /// <summary>Whether a step-up intent from <see cref="HowAsync"/> was made for this session.</summary>
    internal bool IntentMatches(string intent, string? sessionId) => SessionIntents.Matches(protection, IntentPurpose, intent, sessionId);

    /// <summary>
    /// After a provider sign-in made for a step-up: confirms the session when the answer would also let this person sign
    /// in now (SSO on and not switched since <paramref name="startedAt"/>, not deprovisioned or signed out there since,
    /// still granted by the group mapping, access not taken away), is for the session admin's own link at that provider,
    /// and meets the provider's second-factor rule. The caller has checked the ID token, including that the person signed
    /// in just now.
    /// </summary>
    internal async Task<bool> ConfirmProviderAsync(
        RiggingDb db, string sessionId, SignInProvider provider, string subject, GroupList groups, bool mfaProven,
        DateTimeOffset startedAt, long generation, string? address, CancellationToken ct)
    {
        if (await AdminSessions.ValidateAsync(db, sessionId, slide: false, ct) is not { } valid)
        {
            return false;
        }

        var admin = valid.Admin;
        var link = valid.Session.Method == SessionMethods.Oidc(provider.Id)
            ? await db.AdminLinks.AsNoTracking().FirstOrDefaultAsync(
                l => l.AdminId == admin.Id && l.Provider == provider.Id && l.Issuer == provider.Issuer && l.Subject == subject, ct)
            : null;
        var granted = provider.GroupMappings.Count > 0 ? GroupMapping.Role(provider.GroupMappings, groups) is not null : link?.Grant == LinkGrants.Cli;
        var problem = link is null ? "another person signed in"
            : await ExternalSignIn.RefusalAsync(db, provider.Id, provider.Issuer!, subject, startedAt, generation, ct) is { } refusal ? refusal
            : admin.DeauthorizedAt > startedAt ? "access taken away"
            : !granted ? "no mapped role"
            : !(mfaProven || provider.TwoFactor == TwoFactorRule.TrustProvider) ? "no second factor"
            : null;
        var ok = problem is null;
        AgentAudit.Add(db, time, $"admin {admin.UserName}", ok ? "admin.stepup" : "admin.stepup.failed",
            ok ? $"with {provider.Id}" : $"{provider.Id}: {problem}", address);
        await db.SaveChangesAsync(ct);
        if (ok)
        {
            Confirm(sessionId);
        }

        return ok;
    }

    /// <summary>Records a provider step-up whose answer was refused before it could be checked against the session.</summary>
    internal async Task RefusedAsync(RiggingDb db, string sessionId, string reason, string? address, CancellationToken ct)
    {
        var who = await AdminSessions.ValidateAsync(db, sessionId, slide: false, ct) is { } valid ? $"admin {valid.Admin.UserName}" : "anonymous";
        AgentAudit.Add(db, time, who, "admin.stepup.failed", reason, address);
        await db.SaveChangesAsync(ct);
    }

    private void Confirm(string sessionId)
    {
        var now = time.GetUtcNow();
        foreach (var (id, at) in _confirmed)
        {
            if (now - at >= Lifetime)
            {
                _confirmed.TryRemove(id, out _);
            }
        }

        _confirmed[sessionId] = now;
    }

    private SignInProvider? ProviderOf(AdminSession session) =>
        session.Method.StartsWith("oidc:", StringComparison.Ordinal) ? settings.Provider(session.Method["oidc:".Length..]) : null;
}
