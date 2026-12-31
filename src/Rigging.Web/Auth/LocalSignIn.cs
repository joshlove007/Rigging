using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using Rigging.Contracts.Mail;

namespace Rigging.Web.Auth;

/// <summary>
/// Local accounts' sign-in options, set in Settings (HomePort's sign-in settings): lockout, remember me, self-service
/// registration and password recovery, and the mail server recovery sends through. The mail password is encrypted with
/// Data Protection and the registration password is stored hashed.
/// </summary>
internal sealed record LocalSignIn
{
    public int MaxAttempts { get; init; } = SignInThrottle.AddressAndUserLimit;
    public int LockoutMinutes { get; init; } = 15;
    public bool RememberMeDefault { get; init; } = true;
    public int RememberMeDays { get; init; } = 7;
    public bool Registration { get; init; }
    public string? RegistrationPasswordHash { get; init; }
    public bool Recovery { get; init; }
    public string MailHost { get; init; } = string.Empty;
    public int MailPort { get; init; } = 587;
    public string MailSecurity { get; init; } = MailSettings.SecurityStartTls;
    public string MailUserName { get; init; } = string.Empty;
    public string? MailPasswordProtected { get; init; }
    public string MailFrom { get; init; } = string.Empty;

    public bool MailConfigured => MailHost.Length > 0 && MailAddresses.IsUsable(MailFrom);
}


internal sealed class LocalSignInStore(IServiceScopeFactory scopes, IDataProtectionProvider protection, SignInThrottle throttle, TimeProvider time) : IDisposable
{
    public const string Key = "signin.local";
    private const string MailPurpose = "Rigging.Settings.MailPassword";

    public LocalSignIn Current { get; private set; } = new();

    public async Task LoadAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if ((await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == Key, ct))?.Value is { } value)
        {
            Apply(JsonSerializer.Deserialize<LocalSignIn>(value)!);
        }
    }

    private readonly SemaphoreSlim _saving = new(1, 1);

    /// <summary>
    /// Saves the options; <paramref name="registrationPassword"/> and <paramref name="mailPassword"/> replace the stored
    /// ones when given. Returns why nothing was saved, or null.
    /// </summary>
    public async Task<string?> SaveAsync(
        LocalSignIn draft, string? registrationPassword, string? mailPassword, bool publicUrlHttps, string actor, string? address, CancellationToken ct = default)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        await _saving.WaitAsync(ct);
        try
        {
            return await SaveOneAsync(draft, registrationPassword, mailPassword, publicUrlHttps, actor, address, ct);
        }
        finally
        {
            _saving.Release();
        }
    }

    public void Dispose() => _saving.Dispose();

    private async Task<string?> SaveOneAsync(
        LocalSignIn draft, string? registrationPassword, string? mailPassword, bool publicUrlHttps, string actor, string? address, CancellationToken ct)
    {
        var old = Current;
        var next = draft with { RegistrationPasswordHash = old.RegistrationPasswordHash, MailPasswordProtected = old.MailPasswordProtected };
        if (next.MaxAttempts is < 1 or > 20 || next.LockoutMinutes is < 1 or > 1440 || next.RememberMeDays is < 1 or > 90)
        {
            return "Use 1 to 20 attempts, a lockout of 1 to 1440 minutes and remember me for 1 to 90 days.";
        }

        if (next.MailSecurity is not (MailSettings.SecurityNone or MailSettings.SecurityStartTls or MailSettings.SecurityTls))
        {
            return "Choose STARTTLS, TLS or none.";
        }

        // A password never goes to a server it wasn't given for.
        if (old.MailPasswordProtected is not null && (old.MailHost != next.MailHost || old.MailPort != next.MailPort || old.MailUserName != next.MailUserName))
        {
            next = next with { MailPasswordProtected = null };
        }

        if (!string.IsNullOrEmpty(mailPassword))
        {
            next = next with { MailPasswordProtected = protection.CreateProtector(MailPurpose).Protect(mailPassword) };
        }

        if (!string.IsNullOrEmpty(registrationPassword))
        {
            if (AdminPasswords.Problem(registrationPassword) is { } problem)
            {
                return "Registration password: " + problem;
            }

            next = next with { RegistrationPasswordHash = AdminPasswords.Hash(registrationPassword) };
        }

        if (next.Registration && next.RegistrationPasswordHash is null)
        {
            return "Set a registration password before turning registration on.";
        }

        if (next.Recovery && next.MailSecurity == MailSettings.SecurityNone && next.MailUserName.Length > 0)
        {
            return "A mail user name and password need STARTTLS or TLS; choose one, or remove the user name.";
        }

        if (next.Recovery && (!publicUrlHttps || !next.MailConfigured || (next.MailUserName.Length > 0 && next.MailPasswordProtected is null)))
        {
            return "Password recovery needs an https Rigging:PublicUrl, a mail server and sender address, and the mail password.";
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var row = await db.Settings.FindAsync([Key], ct);
        if (row is null)
        {
            db.Settings.Add(row = new Setting { Key = Key });
        }

        row.Value = JsonSerializer.Serialize(next);
        row.UpdatedAt = time.GetUtcNow();
        AuditLog.Add(db, actor, "settings.signin.local",
            $"attempts {next.MaxAttempts}, registration {(next.Registration ? "on" : "off")}, recovery {(next.Recovery ? "on" : "off")}", address);
        await db.SaveChangesAsync(ct);
        Apply(next);
        return null;
    }

    /// <summary>The mail server as <paramref name="options"/> says, with the password; null when it can't be used.</summary>
    public SmtpTarget? Target(LocalSignIn options, string? typedPassword = null)
    {
        if (!options.MailConfigured)
        {
            return null;
        }

        var password = typedPassword;
        var current = Current;
        var sameServer = options.MailHost == current.MailHost && options.MailPort == current.MailPort && options.MailUserName == current.MailUserName;
        if (string.IsNullOrEmpty(password) && sameServer && current.MailPasswordProtected is { } stored)
        {
            try
            {
                password = protection.CreateProtector(MailPurpose).Unprotect(stored);
            }
            catch (CryptographicException)
            {
                return null;
            }
        }

        return options.MailUserName.Length > 0 && string.IsNullOrEmpty(password)
            ? null
            : new SmtpTarget(options.MailHost, options.MailPort, options.MailSecurity, options.MailUserName, password, options.MailFrom, "Rigging");
    }

    private void Apply(LocalSignIn options)
    {
        Current = options;
        throttle.Configure(options.MaxAttempts, TimeSpan.FromMinutes(options.LockoutMinutes));
    }
}
