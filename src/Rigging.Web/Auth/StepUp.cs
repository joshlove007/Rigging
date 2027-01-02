using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Settings;

namespace Rigging.Web.Auth;

/// <summary>How an admin confirms it's them: their authenticator code, or signing in again at their provider.</summary>
public enum StepUpWay { Code, Provider, None }

/// <summary>
/// The way, and which provider: for <see cref="StepUpWay.Provider"/>, and for a <see cref="StepUpWay.Code"/> whose
/// session signed in through one that proved the second factor, so signing in there again is the other way.
/// </summary>
public sealed record StepUpNeed(StepUpWay Way, string? ProviderName = null, string? ProviderId = null);

/// <summary>What saving "Confirm it's you before sensitive changes" did.</summary>
public enum ConfirmSaved
{
    Saved,
    Unchanged,

    /// <summary>It would ask less than before, and the session hasn't just confirmed it's the admin for that.</summary>
    NeedsConfirm,

    /// <summary>Not a live signed-in session.</summary>
    Refused,
}

/// <summary>
/// The server's half of the "Confirm it's you" gate, asked by whatever makes a sensitive change. The other half, the
/// dialog, is <see cref="Components.Parts.IConfirmGate"/>. The shared library replaces both later (OwnWaters C27). In
/// another site's frame the same rules apply, behind the frame guard (Framing/FramedSubmits.cs).
/// </summary>
internal interface IConfirmCheck
{
    /// <summary>
    /// Whether this session may make a change of <paramref name="group"/> now. Where the group asks every time, this
    /// uses the confirm up.
    /// </summary>
    Task<bool> AllowsAsync(string? sessionId, ConfirmGroup group, CancellationToken ct);

    /// <summary>
    /// For a change that always asks, whatever the setting or a group says: uses up a confirm made for exactly
    /// <paramref name="scope"/>.
    /// </summary>
    Task<bool> AllowsNewAsync(string? sessionId, ConfirmScope scope, CancellationToken ct);
}

/// <summary>
/// One small sign-in window at a provider, for one confirm. Its result never travels through the browser: the callback
/// answers it here, and the dialog that opened it hears.
/// </summary>
internal sealed class ConfirmWindow(string id, string sessionId, ConfirmScope scope, DateTimeOffset openedAt)
{
    public string Id { get; } = id;

    public string SessionId { get; } = sessionId;

    public ConfirmScope Scope { get; } = scope;

    public DateTimeOffset OpenedAt { get; } = openedAt;

    /// <summary>The last answer: null while nothing came back yet.</summary>
    public bool? Confirmed { get; private set; }

    public event Action<bool>? Answered;

    public void Answer(bool confirmed)
    {
        Confirmed = confirmed;
        Answered?.Invoke(confirmed);
    }
}

/// <summary>
/// What a confirm is for: a group of changes, the setting itself, or one change that gives a home portal more
/// (<paramref name="Change"/>).
/// </summary>
public readonly record struct ConfirmScope(ConfirmGroup? Group, string? Change = null)
{
    public static readonly ConfirmScope Setting = new((ConfirmGroup?)null);

    public static readonly ConfirmScope HostSearch = new(null, "letting a home portal's search find apps, containers and hosts");

    /// <summary>The frame guard's own ask, for one click on <paramref name="action"/>.</summary>
    public static ConfirmScope ForSubmit(string action) => new(null, $"a change in a frame ({action})") { InFrame = true };

    /// <summary>The frame guard's ask. Only the account's own code answers it, never a sign-in at a provider.</summary>
    public bool InFrame { get; init; }

    public static ConfirmScope ForFraming(string origin)
    {
        ArgumentException.ThrowIfNullOrEmpty(origin);
        return new(null, $"letting {origin} frame Rigging");
    }

    public static implicit operator ConfirmScope(ConfirmGroup group) => new(group);

    public override string ToString() =>
        Group is { } group ? ConfirmPolicy.Info(group).Label : Change ?? "the Confirm it's you setting";
}

/// <summary>
/// "Confirm it's you" before sensitive changes (OwnWaters docs/suite/confirm-its-you.md): one setting, on every N hours
/// or off, with a choice per group. An admin with Rigging's authenticator types a new code (or a recovery code), checked
/// like a sign-in code: the same throttle, and a code works once. That's so wherever they signed in from. Where they
/// signed in through a provider that proved the second factor, they can sign in there again instead, and an admin with
/// no authenticator here has only that: in a small window, with <c>prompt=login</c> and <c>max_age=0</c>, and the answer
/// must be for the same linked person, signed in since the window opened, with the second factor the provider's rule
/// asks for. The window
/// of hours is counted from the confirm and doesn't move; it's kept on the session, so it ends with the session. A group
/// that asks every time takes a confirm made for it, once. Codes are never logged or audited.
/// </summary>
internal sealed class StepUp(
    IServiceScopeFactory scopes, IDataProtectionProvider protection, SignInThrottle throttle, SignInSettings settings, TimeProvider time,
    string? policyFile = null) : IConfirmCheck, IDisposable
{
    /// <summary>How long a confirm made for one change waits to be used, for a group that asks every time.</summary>
    public static readonly TimeSpan GrantLifetime = TimeSpan.FromMinutes(5);

    /// <summary>
    /// A sign-in this recent counts for an account with no password or authenticator here, when its provider doesn't ask
    /// again: signing out and in always works. Not with SHIP, which always asks again.
    /// </summary>
    public static readonly TimeSpan RecentSignIn = TimeSpan.FromMinutes(10);

    public const string SettingKey = "security.confirm";
    public const string RestoredKey = "security.confirm.restored";
    public const string WeakenedAction = "settings.confirm.weakened";
    // In that entry's detail, before the list of what asks less now: "<name> <before> to <after>", comma separated.
    public const string WeakerMark = "; weaker: ";
    public const string ChangedAction = "settings.confirm.changed";
    public const string RestoredAction = "settings.confirm.restored";

    private static readonly TimeSpan WindowLifetime = TimeSpan.FromMinutes(10);

    private readonly ConcurrentDictionary<(string Session, ConfirmScope Scope), DateTimeOffset> _grants = new();
    private readonly ConcurrentDictionary<string, ConfirmWindow> _windows = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _saving = new(1, 1);

    public void Dispose() => _saving.Dispose();

    public async Task<ConfirmPolicy> PolicyAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        return await PolicyAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), ct);
    }

    public async Task<bool> AllowsAsync(string? sessionId, ConfirmGroup group, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if (await SessionAsync(db, sessionId, ct) is not { } valid)
        {
            return false;
        }

        var policy = await PolicyAsync(db, ct);
        return policy.ChoiceFor(group) switch
        {
            ConfirmChoice.DontAsk => true,
            ConfirmChoice.EveryTime => Take(valid.Session.Id, group) || Framing.FramedSubmit.TakeAnew(),
            // A confirm made for this click counts even where it didn't start the hours (see How).
            _ => !policy.On || Within(valid.Session.ConfirmedAt, TimeSpan.FromHours(policy.Hours)) || Framing.FramedSubmit.Anew,
        };
    }

    /// <summary>
    /// Whether to ask before a change of <paramref name="group"/>, without using anything up: every time where the group
    /// says so, else by the setting. Framed or not, except that a click the frame guard already confirmed isn't asked twice.
    /// </summary>
    public async Task<bool> NeedsAskingAsync(string? sessionId, ConfirmGroup group, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if (await SessionAsync(db, sessionId, ct) is not { } valid)
        {
            return true;
        }

        var policy = await PolicyAsync(db, ct);
        return policy.ChoiceFor(group) switch
        {
            ConfirmChoice.DontAsk => false,
            ConfirmChoice.EveryTime => !Framing.FramedSubmit.Anew,
            _ => policy.On && !Within(valid.Session.ConfirmedAt, TimeSpan.FromHours(policy.Hours)) && !Framing.FramedSubmit.Anew,
        };
    }

    public async Task<bool> AllowsNewAsync(string? sessionId, ConfirmScope scope, CancellationToken ct)
    {
        await using var services = scopes.CreateAsyncScope();
        var db = services.ServiceProvider.GetRequiredService<RiggingDb>();
        return await SessionAsync(db, sessionId, ct) is { } valid && (Take(valid.Session.Id, scope) || Framing.FramedSubmit.TakeAnew());
    }

    /// <summary>
    /// Whether <see cref="AllowsNewAsync"/> would say yes now, using nothing up. For a page that shows its form only then
    /// (Dock pairing).
    /// </summary>
    public async Task<bool> HasNewAsync(string? sessionId, ConfirmScope scope, CancellationToken ct)
    {
        await using var services = scopes.CreateAsyncScope();
        var db = services.ServiceProvider.GetRequiredService<RiggingDb>();
        return await SessionAsync(db, sessionId, ct) is { } valid
            && _grants.TryGetValue((valid.Session.Id, scope), out var at) && Within(at, GrantLifetime);
    }

    /// <summary>
    /// Whether a provider's <c>auth_time</c> is a sign-in made for the confirm that began at <paramref name="started"/>:
    /// later than that, with no allowance before it. More than the clock allowance ahead of <paramref name="now"/> counts
    /// as no time. This is stricter than an ordinary sign-in's rule, as the suite's shared confirm has it.
    /// </summary>
    internal static bool SignedInFor(long? authTime, DateTimeOffset started, DateTimeOffset now) =>
        // In whole seconds, which for a whole auth_time is the same as comparing the exact times.
        authTime is { } at && at > started.ToUnixTimeSeconds() && at <= (now + IdTokenRules.Skew).ToUnixTimeSeconds();

    /// <summary>How the admin of this session confirms it's them.</summary>
    public async Task<StepUpNeed> HowAsync(string? sessionId, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        return await SessionAsync(db, sessionId, ct) is { } valid ? How(valid) : new(StepUpWay.None);
    }

    // An account with its own authenticator confirms with it, wherever it signed in from (the suite's standard). Where the
    // provider proved the second factor at sign-in, signing in there again also works, so a lost or forgotten
    // authenticator locks nobody out.
    private StepUpNeed How(ValidSession valid)
    {
        var provider = valid.Session.SecondFactor == SecondFactors.Provider
            && valid.Session.Method.StartsWith("oidc:", StringComparison.Ordinal)
            && settings.Provider(valid.Session.Method["oidc:".Length..]) is { Enabled: true } used
                ? used
                : null;
        var way = valid.Admin.TotpSecretProtected is not null ? StepUpWay.Code
            : provider is not null ? StepUpWay.Provider
            : StepUpWay.None;
        return new(way, provider?.Name, provider?.Id);
    }

    /// <summary>
    /// Checks a fresh authenticator code, or an unused recovery code, for the session's admin. A code works once, and
    /// wrong ones count against the same limit as at sign-in.
    /// </summary>
    public async Task<bool> ConfirmCodeAsync(string? sessionId, string? code, ConfirmScope scope, string? address, CancellationToken ct)
    {
        await using var services = scopes.CreateAsyncScope();
        var db = services.ServiceProvider.GetRequiredService<RiggingDb>();
        if (await SessionAsync(db, sessionId, ct) is not { } valid || How(valid) is not { Way: StepUpWay.Code })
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
            var recovery = admin.RecoveryCodes;
            var mine = db.Admins.Where(a => a.Id == admin.Id && !a.Disabled && a.Status == AdminStatuses.Active && a.CredentialStamp == stamp);
            // Claimed in one statement, as at sign-in, so the same code can't win twice.
            var with = "with the authenticator";
            var claimed = step is not null && await mine
                .Where(a => a.LastTotpStep == null || a.LastTotpStep < step)
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.LastTotpStep, step), ct) == 1;
            if (step is null && Totp.UseRecoveryCode(recovery, code) is { } remaining)
            {
                with = "with a recovery code";
                claimed = await mine.Where(a => a.RecoveryCodes == recovery)
                    .ExecuteUpdateAsync(s => s.SetProperty(a => a.RecoveryCodes, remaining), ct) == 1;
            }

            AgentAudit.Add(db, time, $"admin {admin.UserName}", claimed ? "admin.stepup" : "admin.stepup.failed",
                claimed ? $"{with}, for {scope}" : "wrong code", address);
            await db.SaveChangesAsync(ct);
            if (!claimed)
            {
                return false;
            }

            attempt.Succeeded();
            await ConfirmAsync(db, valid.Session.Id, scope, ct);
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

    /// <summary>A window for one confirm at the session's provider, opened by <see cref="WindowPath"/>.</summary>
    public ConfirmWindow OpenWindow(string sessionId, ConfirmScope scope)
    {
        var now = time.GetUtcNow();
        foreach (var (id, old) in _windows)
        {
            if (now - old.OpenedAt >= WindowLifetime)
            {
                _windows.TryRemove(id, out _);
            }
        }

        var window = new ConfirmWindow(Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), sessionId, scope, now);
        _windows[window.Id] = window;
        return window;
    }

    /// <summary>Where the window goes: the provider's challenge, for this window only.</summary>
    public static string WindowPath(ConfirmWindow window, string providerId) =>
        OidcSetup.ChallengePath.Replace("{provider}", Uri.EscapeDataString(providerId), StringComparison.Ordinal)
        + $"?confirm={Uri.EscapeDataString(window.Id)}";

    /// <summary>The window <paramref name="id"/>, only for the session it was opened for, and not an old one.</summary>
    internal ConfirmWindow? Window(string? id, string? sessionId) =>
        id is not null && sessionId is not null && _windows.TryGetValue(id, out var window) && window.SessionId == sessionId
            && time.GetUtcNow() - window.OpenedAt < WindowLifetime
            ? window
            : null;

    /// <summary>
    /// After a provider sign-in made to confirm it's them: confirms the session when the answer would also let this person
    /// sign in now (SSO on and not switched since <paramref name="startedAt"/>, not deprovisioned or signed out there
    /// since, still granted by the group mapping, access not taken away), is for the session admin's own link at that
    /// provider, meets the provider's second-factor rule, and is a sign-in made since it was asked for
    /// (<paramref name="signedInAgain"/>). A provider other than SHIP that didn't ask again is let through only for an
    /// account with no password or authenticator here, signed in to Rigging in the last ten minutes. A SHIP confirm always
    /// takes a new sign-in. A provider never answers the frame
    /// guard's ask (<see cref="ConfirmScope.InFrame"/>). The caller has checked the ID token.
    /// </summary>
    internal async Task<bool> ConfirmProviderAsync(
        RiggingDb db, string sessionId, SignInProvider provider, string subject, GroupList groups, bool mfaProven, bool signedInAgain,
        DateTimeOffset startedAt, long generation, ConfirmScope scope, string? address, CancellationToken ct)
    {
        if (await SessionAsync(db, sessionId, ct) is not { } valid)
        {
            return false;
        }

        var admin = valid.Admin;
        var link = valid.Session.Method == SessionMethods.Oidc(provider.Id)
            ? await db.AdminLinks.AsNoTracking().FirstOrDefaultAsync(
                l => l.AdminId == admin.Id && l.Provider == provider.Id && l.Issuer == provider.Issuer && l.Subject == subject, ct)
            : null;
        var granted = provider.GroupMappings.Count > 0 ? GroupMapping.Role(provider.GroupMappings, groups) is not null : link?.Grant == LinkGrants.Cli;
        var recent = provider.Preset != "ship" && admin.TotpSecretProtected is null && admin.PasswordHash is null
            && Within(valid.Session.CreatedAt, RecentSignIn);
        var problem = scope.InFrame ? "not from inside another site"
            : link is null ? "another person signed in"
            : await ExternalSignIn.RefusalAsync(db, provider.Id, provider.Issuer!, subject, startedAt, generation, ct) is { } refusal ? refusal
            : admin.DeauthorizedAt > startedAt ? "access taken away"
            : !granted ? "no mapped role"
            : !(mfaProven || provider.TwoFactor == TwoFactorRule.TrustProvider) ? "no second factor"
            : !(signedInAgain || recent) ? "the provider didn't ask for a new sign-in"
            : null;
        var ok = problem is null;
        var how = signedInAgain ? $"with {provider.Id}" : $"with {provider.Id}, by the sign-in to Rigging just before";
        AgentAudit.Add(db, time, $"admin {admin.UserName}", ok ? "admin.stepup" : "admin.stepup.failed",
            ok ? $"{how}, for {scope}" : $"{provider.Id}: {problem}", address);
        await db.SaveChangesAsync(ct);
        if (ok)
        {
            await ConfirmAsync(db, valid.Session.Id, scope, ct);
        }

        return ok;
    }

    /// <summary>Records a provider confirm whose answer was refused before it could be checked against the session.</summary>
    internal async Task RefusedAsync(RiggingDb db, string sessionId, string reason, string? address, CancellationToken ct)
    {
        var who = await AdminSessions.ValidateAsync(db, sessionId, slide: false, ct) is { } valid ? $"admin {valid.Admin.UserName}" : "anonymous";
        db.ChangeTracker.Clear();
        AgentAudit.Add(db, time, who, "admin.stepup.failed", reason, address);
        await db.SaveChangesAsync(ct);
    }

    /// <summary>
    /// Saves the setting. Only a signed-in person can; a choice that asks less than now, in any way, needs a confirm made
    /// for it just before, and is audited as weakened (which alerts).
    /// </summary>
    public async Task<ConfirmSaved> SetPolicyAsync(ConfirmPolicy next, Actor actor, string? sessionId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(next);
        ArgumentNullException.ThrowIfNull(actor);
        Framing.FramedSubmit.Demand();
        await _saving.WaitAsync(ct);
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            if (await SessionAsync(db, sessionId, ct) is not { } valid)
            {
                return ConfirmSaved.Refused;
            }

            var current = await PolicyAsync(db, ct);
            if (current.Equals(next))
            {
                return ConfirmSaved.Unchanged;
            }

            var weaker = current.IsWeakenedBy(next);
            if (weaker && !(Take(valid.Session.Id, ConfirmScope.Setting) || Framing.FramedSubmit.TakeAnew()))
            {
                return ConfirmSaved.NeedsConfirm;
            }

            // The copy beside the database holds the stronger of the two until the database has the new one, so a stop
            // half way through never ends up weaker than what was asked for.
            WriteCopy(ConfirmPolicy.Stronger(current, next));
            var details = $"from {current.Describe()} to {next.Describe()}";
            if (weaker)
            {
                details += WeakerMark + string.Join(", ", current.Weakenings(next).Select(w => $"{w.Setting} {w.Before} to {w.After}"));
            }

            await HomePortSettings.WriteAsync(db, SettingKey, s => s.Value = next.Serialize(), actor.Name, actor.Address,
                weaker ? WeakenedAction : ChangedAction, details, CancellationToken.None);
            WriteCopy(next);
            await db.Settings.Where(s => s.Key == RestoredKey).ExecuteDeleteAsync(CancellationToken.None);
            return ConfirmSaved.Saved;
        }
        finally
        {
            _saving.Release();
        }
    }

    /// <summary>
    /// At startup: a restored database never weakens the setting. A copy of it is kept in a file beside the database, and
    /// the stronger of the two is kept, for the setting and for each group.
    /// </summary>
    public async Task KeepStrongerAsync(CancellationToken ct)
    {
        if (policyFile is null)
        {
            return;
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var database = await PolicyAsync(db, ct);
        var kept = File.Exists(policyFile) && ConfirmPolicy.TryParse(await File.ReadAllTextAsync(policyFile, ct)) is { } before
            ? ConfirmPolicy.Stronger(before, database)
            : database;
        if (!kept.Equals(database))
        {
            var words = $"Kept {kept.Describe()}: the restored database had {database.Describe()}.";
            await HomePortSettings.WriteAsync(db, SettingKey, s => s.Value = kept.Serialize(), "system", null, RestoredAction, words, ct);
            await HomePortSettings.WriteAsync(db, RestoredKey, s => s.Value = words, "system", null, RestoredAction, "noted on the settings page", ct);
        }

        WriteCopy(kept);
    }

    /// <summary>What a restore kept, until the setting is next saved.</summary>
    public async Task<string?> RestoredNoteAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        return (await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == RestoredKey, ct))?.Value;
    }

    private void WriteCopy(ConfirmPolicy policy)
    {
        if (policyFile is null)
        {
            return;
        }

        // Whole or not at all: a half-written copy would be ignored at the next start.
        var part = policyFile + ".part";
        File.WriteAllText(part, policy.Serialize());
        File.Move(part, policyFile, overwrite: true);
    }

    private static async Task<ConfirmPolicy> PolicyAsync(RiggingDb db, CancellationToken ct) =>
        ConfirmPolicy.Parse((await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == SettingKey, ct))?.Value);

    private static async Task<ValidSession?> SessionAsync(RiggingDb db, string? sessionId, CancellationToken ct) =>
        sessionId is null ? null : await AdminSessions.ValidateAsync(db, sessionId, slide: false, ct);

    // Counted from a moment in the past: a clock set back never stretches it.
    private bool Within(DateTimeOffset? at, TimeSpan span) =>
        at is { } then && time.GetUtcNow() - then is var age && age < span && age > TimeSpan.FromMinutes(-2);

    private bool Take(string sessionId, ConfirmScope scope) => _grants.TryRemove((sessionId, scope), out var at) && Within(at, GrantLifetime);

    private async Task ConfirmAsync(RiggingDb db, string sessionId, ConfirmScope scope, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        foreach (var (key, at) in _grants)
        {
            if (now - at >= GrantLifetime)
            {
                _grants.TryRemove(key, out _);
            }
        }

        await db.AdminSessions.Where(s => s.Id == sessionId).ExecuteUpdateAsync(s => s.SetProperty(x => x.ConfirmedAt, now), ct);

        _grants[(sessionId, scope)] = now;
    }
}
