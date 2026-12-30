using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Auth.Ldap;

/// <summary>
/// The sign-in form when LDAP is on (adapted from HomePort). A local admin's password is checked by Rigging and never
/// sent to the directory. Any other name is looked up with the search account (with its groups), then bound as that
/// person with the typed password; a name the directory doesn't have is never bound. What follows is the same as for any
/// external sign-in (<see cref="ExternalSignIn"/>): the group mapping decides, and Rigging's own two-factor code.
/// Every failure gives the same answer.
/// </summary>
internal sealed partial class DirectorySignIn(
    RiggingDb db, SignInSettings settings, LdapGateway gateway, IDataProtectionProvider protection, SignInThrottle throttle,
    SignInFlow flow, ExternalSignIn external, LdapFailures failures, TimeProvider time, ILogger<DirectorySignIn> logger)
{
    public const string BindPasswordPurpose = "Rigging.Settings.LdapBindPassword";

    public async Task<SignInResult> CheckPasswordAsync(HttpContext http, string? userName, string? password, string? returnUrl, bool? remember = null)
    {
        var ldap = settings.Ldap;
        var login = userName?.Trim();
        // An empty password would be an "unauthenticated bind", which the directory answers with success.
        if (!ldap.Enabled || string.IsNullOrEmpty(password) || string.IsNullOrEmpty(login) || login.Length > 256)
        {
            return await flow.CheckPasswordAsync(http, userName, password, returnUrl, remember);
        }

        var ct = http.RequestAborted;
        var name = AdminNames.Normalize(login);
        var sso = await SsoSwitch.ReadAsync(db, ct);
        var localAccount = name is not null && await db.Admins.AnyAsync(a => a.UserName == name && a.PasswordHash != null, ct);
        if (localAccount && ldap.DirectoryOnly && !sso.Off && await ReachableAsync(ldap, ct))
        {
            // "Directory only": local passwords stand in only while the directory can't be reached (break-glass). Throttled
            // like any password, so this answer doesn't give local names away.
            return throttle.StartPassword(http, name!) is null
                ? SignInResult.Limited
                : await FailedAsync(http, $"admin {name}: local passwords are off while the directory answers");
        }

        if (sso.Off || localAccount)
        {
            return await flow.CheckPasswordAsync(http, userName, password, returnUrl, remember);
        }

        var started = time.GetUtcNow();
        if (throttle.StartPassword(http, name ?? login) is not { } attempt)
        {
            return SignInResult.Limited;
        }

        var (person, id, failure) = await VerifyAsync(ldap, login, password, ct);
        if (person is null)
        {
            return await FailedAsync(http, failure!);
        }

        var groups = GroupsOf(person);
        var outcome = await external.CompleteAsync(http, new ExternalIdentity(
            AdminOrigins.Ldap, AdminOrigins.Ldap, id.ToString("D"), NameOf(person, login),
            groups, MfaProven: false, started, sso.Generation, returnUrl,
            Profile: new Profiles.ProviderProfile(person.DisplayName, person.Email, person.Photo is { } photo ? _ => Task.FromResult<byte[]?>(photo) : null),
            Remember: remember));
        if (outcome is not (ExternalOutcome.NeedsCode or ExternalOutcome.NeedsSetup))
        {
            return SignInResult.Failed;
        }

        attempt.Succeeded();
        return outcome == ExternalOutcome.NeedsSetup ? SignInResult.NeedsSetup : SignInResult.NeedsCode;
    }

    /// <summary>Checks a name and password against the directory and reads the person, or says why not.</summary>
    public async Task<(LdapPerson? Person, Guid Id, string? Failure)> VerifyAsync(LdapSignIn ldap, string login, string password, CancellationToken ct)
    {
        if (LdapSettings.From(ldap.Hosts, ldap.StartTls, ldap.DirectoryType) is not { } server || ldap.BaseDn is null ||
            (!ldap.DirectBind && ldap.BindUsername is null))
        {
            return (null, default, "LDAP sign-in isn't completely set up");
        }

        string? bindPassword = null;
        if (!ldap.DirectBind && (bindPassword = BindPassword(ldap, protection)) is null)
        {
            return (null, default, "LDAP sign-in isn't completely set up");
        }

        // A few at a time: a slow directory mustn't tie up every thread.
        if (!await failures.Gate.WaitAsync(TimeSpan.FromSeconds(5), ct))
        {
            return (null, default, "the directory is busy");
        }

        try
        {
            return ldap.DirectBind
                ? await DirectAsync(ldap, server, login, password)
                : await SearchAndBindAsync(ldap, server, bindPassword!, login, password);
        }
        finally
        {
            failures.Gate.Release();
        }
    }

    // Not cancelled with the request: the slot is held until the directory has answered.
    private async Task<(LdapPerson?, Guid, string?)> SearchAndBindAsync(LdapSignIn ldap, LdapSettings server, string bindPassword, string login, string password)
    {
        // A refused search password isn't retried by every visitor, which would lock that account.
        var account = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{string.Join(' ', ldap.Hosts)}\n{ldap.BindUsername}\n{bindPassword}")));
        if (failures.SearchRefused(account))
        {
            return (null, default, "the directory refused the search account's password; fix it in Settings > Sign-in");
        }

        var found = await gateway.BindAsync(server, ldap.BindUsername!, bindPassword, Lookup(ldap, null, login, null), CancellationToken.None);
        if (found.Status != LdapBindStatus.Ok)
        {
            LogDirectory(logger, found.Status, found.Error);
            if (found.Status == LdapBindStatus.InvalidCredentials)
            {
                failures.RefuseSearch(account);
            }

            return (null, default, "the directory couldn't be searched");
        }

        if (found.Person is not { DirectoryObjectId: { } id, Dn.Length: > 0 } person)
        {
            return (null, default, "no such directory account");
        }

        // Kept low, across all addresses, so this form can't lock the account in the domain.
        if (!failures.TryReserve(id, ldap.MaxFailuresPerName))
        {
            return (null, default, $"directory account {id}: too many wrong passwords");
        }

        var bound = await gateway.BindAsync(server, person.Dn, password, null, CancellationToken.None);
        if (bound.Status != LdapBindStatus.Ok)
        {
            LogDirectory(logger, bound.Status, bound.Error);
            return (null, default, $"directory account {id}: the directory didn't accept the password");
        }

        failures.Release(id);
        return (person, id, null);
    }

    // HomePort's direct bind. The entry read is the very one that was bound: by its DN, else by the bound UPN or name.
    private async Task<(LdapPerson?, Guid, string?)> DirectAsync(LdapSignIn ldap, LdapSettings server, string login, string password)
    {
        // A name with its own domain or DN parts could bind as one account and read another.
        if (login.IndexOfAny(['@', '\\', ',', '=', '+', '"', '<', '>', ';', '*', '(', ')', '\0']) >= 0 || login.StartsWith('#'))
        {
            return (null, default, "not a directory user name");
        }

        var bindName = (ldap.UserPrefix ?? string.Empty) + login + (ldap.UserSuffix ?? string.Empty);
        var key = new Guid(SHA256.HashData(Encoding.UTF8.GetBytes(login.ToLowerInvariant())).AsSpan(0, 16));
        if (!failures.TryReserve(key, ldap.MaxFailuresPerName))
        {
            return (null, default, "too many wrong passwords for this name");
        }

        // The account name in the very name that was bound, so a prefix can't point the groups at somebody else.
        var account = bindName[(bindName.IndexOf('\\', StringComparison.Ordinal) + 1)..];
        var lookup = bindName.Contains('=', StringComparison.Ordinal) ? Lookup(ldap, bindName, login, null)
            : bindName.Contains('@', StringComparison.Ordinal) ? Lookup(ldap, null, login, $"(userPrincipalName={LdapFilter.Escape(bindName)})")
            : Lookup(ldap, null, login, $"(sAMAccountName={LdapFilter.Escape(account)})");
        var bound = await gateway.BindAsync(server, bindName, password, lookup, CancellationToken.None);
        if (bound.Status != LdapBindStatus.Ok)
        {
            LogDirectory(logger, bound.Status, bound.Error);
            return (null, default, "the directory didn't accept the password");
        }

        failures.Release(key);
        return bound.Person is { DirectoryObjectId: { } id } person ? (person, id, null) : (null, default, "the account couldn't be read");
    }

    private static LdapLookup Lookup(LdapSignIn ldap, string? dn, string login, string? filter) =>
        new(dn, login, ldap.BaseDn!, IncludePhoto: true, ["sAMAccountName", "uid"], new LdapGroupQuery(Nested: true), filter);

    // One probe at a time, remembered briefly, and apart from the sign-in slots, so a busy form can't look like an outage.
    private async Task<bool> ReachableAsync(LdapSignIn ldap, CancellationToken ct)
    {
        if (LdapSettings.From(ldap.Hosts, ldap.StartTls, ldap.DirectoryType) is not { } server)
        {
            return false;
        }

        await failures.Probe.WaitAsync(ct);
        try
        {
            var key = $"{string.Join(' ', ldap.Hosts)}\n{ldap.StartTls}";
            if (failures.Probed is { } last && last.Key == key && time.GetUtcNow() - last.At < TimeSpan.FromSeconds(10))
            {
                return last.Reachable;
            }

            // No server in the answer: the directory was never tried (its CA can't be read), so it can't sign anyone in.
            var answer = await gateway.BindAsync(server, string.Empty, string.Empty, null, CancellationToken.None);
            var reachable = answer.Status != LdapBindStatus.Unreachable && answer.Server is not null;
            failures.Probed = (key, time.GetUtcNow(), reachable);
            return reachable;
        }
        finally
        {
            failures.Probe.Release();
        }
    }

    public static GroupList GroupsOf(LdapPerson person) => person.Groups is { Truncated: false } read
        ? new GroupList([.. read.Items.SelectMany(g => g.Names.Append(LdapNames.NormalizeDn(g.Dn)))], false)
        : new GroupList([], true);

    private static string NameOf(LdapPerson person, string login) =>
        person.Values?.GetValueOrDefault("sAMAccountName") is [var sam, ..] ? sam
        : person.Values?.GetValueOrDefault("uid") is [var uid, ..] ? uid
        : login;

    /// <summary>The search account's password: the one saved in Settings, else <c>BindPasswordFile</c>; null when neither reads.</summary>
    public static string? BindPassword(LdapSignIn ldap, IDataProtectionProvider protection)
    {
        try
        {
            if (ldap.BindPasswordProtected is { } stored)
            {
                return protection.CreateProtector(BindPasswordPurpose).Unprotect(stored);
            }

            return ldap.BindPasswordFile is { } file && File.ReadLines(file).FirstOrDefault()?.Trim() is { Length: > 0 } line ? line : null;
        }
        catch (Exception e) when (e is CryptographicException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private async Task<SignInResult> FailedAsync(HttpContext http, string reason)
    {
        // Never the typed name: it could be someone's password.
        AuditLog.Add(db, http, "anonymous", "admin.signin.failed", $"ldap: {reason}");
        await db.SaveChangesAsync(http.RequestAborted);
        return SignInResult.Failed;
    }

    [LoggerMessage(LogLevel.Warning, "The directory answered {Status}: {Error}")]
    private static partial void LogDirectory(ILogger logger, LdapBindStatus status, string? error);
}

/// <summary>
/// Keeps the sign-in form from locking directory accounts or swamping the directory: wrong passwords per account until
/// 30 minutes pass without one (Active Directory's usual observation window), a refused search password tried once in
/// that time, and a few LDAP sign-ins at once.
/// </summary>
internal sealed class LdapFailures(TimeProvider time) : IDisposable
{
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(30);

    private readonly Dictionary<Guid, List<DateTimeOffset>> _failures = [];
    private readonly Lock _gate = new();
    private (string Account, DateTimeOffset At)? _refusedSearch;

    public SemaphoreSlim Gate { get; } = new(4, 4);

    public SemaphoreSlim Probe { get; } = new(1, 1);

    /// <summary>The last "directory only" reachability probe.</summary>
    public (string Key, DateTimeOffset At, bool Reachable)? Probed { get; set; }

    public bool SearchRefused(string account)
    {
        lock (_gate)
        {
            return _refusedSearch is { } refused && refused.Account == account && time.GetUtcNow() - refused.At < Window;
        }
    }

    public void RefuseSearch(string account)
    {
        lock (_gate)
        {
            _refusedSearch = (account, time.GetUtcNow());
        }
    }

    /// <summary>Counts an attempt before it's made, so parallel attempts can't all slip under the cap.</summary>
    public bool TryReserve(Guid account, int max)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (!_failures.TryGetValue(account, out var at))
            {
                _failures[account] = at = [];
            }

            if (at.Count > 0 && at[^1] <= now - Window)
            {
                at.Clear();
            }

            if (at.Count >= Math.Max(1, max))
            {
                return false;
            }

            at.Add(now);
            return true;
        }
    }

    /// <summary>Takes back one attempt that turned out right; others still under way stay counted.</summary>
    public void Release(Guid account)
    {
        lock (_gate)
        {
            if (_failures.TryGetValue(account, out var at) && at.Count > 0)
            {
                at.RemoveAt(at.Count - 1);
            }
        }
    }

    public void Dispose()
    {
        Gate.Dispose();
        Probe.Dispose();
    }
}
