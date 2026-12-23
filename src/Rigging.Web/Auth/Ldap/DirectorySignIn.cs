using System.Security.Cryptography;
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

    public async Task<SignInResult> CheckPasswordAsync(HttpContext http, string? userName, string? password, string? returnUrl)
    {
        var ldap = settings.Ldap;
        var login = userName?.Trim();
        // An empty password would be an "unauthenticated bind", which the directory answers with success.
        if (!ldap.Enabled || string.IsNullOrEmpty(password) || string.IsNullOrEmpty(login) || login.Length > 256)
        {
            return await flow.CheckPasswordAsync(http, userName, password, returnUrl);
        }

        var ct = http.RequestAborted;
        var name = AdminNames.Normalize(login);
        var sso = await SsoSwitch.ReadAsync(db, ct);
        if (sso.Off || (name is not null && await db.Admins.AnyAsync(a => a.UserName == name && a.PasswordHash != null, ct)))
        {
            return await flow.CheckPasswordAsync(http, userName, password, returnUrl);
        }

        var started = time.GetUtcNow();
        if (throttle.StartPassword(http, name ?? login) is not { } attempt)
        {
            return SignInResult.Limited;
        }

        if (LdapSettings.From(ldap.Hosts) is not { } server || ldap.BaseDn is null || ldap.BindUsername is null ||
            BindPassword(ldap, protection) is not { } bindPassword)
        {
            return await FailedAsync(http, "LDAP sign-in isn't completely set up");
        }

        var lookup = new LdapLookup(null, login, ldap.BaseDn, IncludePhoto: false, ["sAMAccountName"], new LdapGroupQuery(Nested: true));
        var found = await gateway.BindAsync(server, ldap.BindUsername, bindPassword, lookup, ct);
        if (found.Status != LdapBindStatus.Ok)
        {
            LogDirectory(logger, found.Status, found.Error);
            return await FailedAsync(http, "the directory couldn't be searched");
        }

        if (found.Person is not { DirectoryObjectId: { } id, Dn.Length: > 0 } person)
        {
            return await FailedAsync(http, "no such directory account");
        }

        // Kept low, across all addresses, so this form can't lock the account in the domain.
        if (!failures.TryReserve(id, ldap.MaxFailuresPerName))
        {
            return await FailedAsync(http, $"directory account {id}: too many wrong passwords");
        }

        var bound = await gateway.BindAsync(server, person.Dn, password, null, ct);
        if (bound.Status != LdapBindStatus.Ok)
        {
            LogDirectory(logger, bound.Status, bound.Error);
            return await FailedAsync(http, $"directory account {id}: the directory didn't accept the password");
        }

        failures.Clear(id);
        var groups = person.Groups is { Truncated: false } read
            ? new GroupList([.. read.Items.SelectMany(g => g.Names.Append(g.Dn))], false)
            : new GroupList([], true);
        var outcome = await external.CompleteAsync(http, new ExternalIdentity(
            AdminOrigins.Ldap, AdminOrigins.Ldap, id.ToString("D"),
            person.Values?.GetValueOrDefault("sAMAccountName") is [var account, ..] ? account : login,
            groups, MfaProven: false, started, sso.Generation, returnUrl));
        if (outcome is not (ExternalOutcome.NeedsCode or ExternalOutcome.NeedsSetup))
        {
            return SignInResult.Failed;
        }

        attempt.Succeeded();
        return outcome == ExternalOutcome.NeedsSetup ? SignInResult.NeedsSetup : SignInResult.NeedsCode;
    }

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

/// <summary>Wrong directory passwords per account in the last 30 minutes (Active Directory's usual lockout window).</summary>
internal sealed class LdapFailures(TimeProvider time)
{
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(30);

    private readonly Dictionary<Guid, List<DateTimeOffset>> _failures = [];
    private readonly Lock _gate = new();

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

            at.RemoveAll(t => t <= now - Window);
            if (at.Count >= Math.Max(1, max))
            {
                return false;
            }

            at.Add(now);
            return true;
        }
    }

    public void Clear(Guid account)
    {
        lock (_gate)
        {
            _failures.Remove(account);
        }
    }
}
