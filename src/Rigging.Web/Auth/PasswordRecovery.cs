using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using Rigging.Web.Hosting;
using Rigging.Contracts.Mail;

namespace Rigging.Web.Auth;

/// <summary>
/// "Forgot password?" for local admins (adapted from HomePort): an emailed link, good for 30 minutes and once, sets a new
/// password. Two-factor sign-in stays as it is. Accounts from a provider are told to reset there. The request answers the
/// same whether or not anyone matches, and mail goes out in the background.
/// </summary>
internal sealed partial class PasswordRecovery(
    IServiceScopeFactory scopes, LocalSignInStore local, IDataProtectionProvider protection, PublicUrl publicUrl, TimeProvider time,
    ILogger<PasswordRecovery> logger)
{
    public const int EmailsPerHour = 3;
    private static readonly TimeSpan LinkLifetime = TimeSpan.FromMinutes(30);

    private readonly Dictionary<int, List<DateTimeOffset>> _sent = [];
    private readonly Lock _gate = new();

    private ITimeLimitedDataProtector Protector => protection.CreateProtector("Rigging.Auth.PasswordReset").ToTimeLimitedDataProtector();

    // Links carry a password reset, so only over HTTPS.
    public bool Available => local.Current.Recovery && publicUrl.Base?.Scheme == Uri.UriSchemeHttps && local.Current.MailConfigured;

    /// <summary>Sends a link to the local admin with this user name or email, if there is one, without waiting.</summary>
    public void Request(string identifier, string? address) => _ = Task.Run(() => SendAsync(identifier.Trim(), address));

    internal async Task SendAsync(string identifier, string? address)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var name = AdminNames.Normalize(identifier);
            var email = identifier;
            var found = await db.Admins.AsNoTracking()
                .Where(a => !a.Disabled && a.Status == AdminStatuses.Active && a.Email != null &&
                            (a.UserName == name || EF.Functions.Collate(a.Email, "NOCASE") == email))
                .Take(3).ToListAsync();
            foreach (var admin in found)
            {
                if (!Available || !MailAddresses.IsUsable(admin.Email) || !Allow(admin.Id) || local.Current is not { } options || local.Target(options) is not { } server)
                {
                    continue;
                }

                var external = admin.PasswordHash is null || await db.AdminLinks.AnyAsync(l => l.AdminId == admin.Id);
                var body = external
                    ? $"Someone asked to reset the Rigging password for {admin.UserName}. That account signs in through your organisation's sign-in, so reset your password there."
                    : $"Someone asked to reset the Rigging password for {admin.UserName}. To choose a new one, open this link within 30 minutes:\n\n" +
                      publicUrl.For("/signin/reset?token=" + Uri.EscapeDataString(Protector.Protect($"{admin.Id}\n{admin.CredentialStamp}", LinkLifetime))).AbsoluteUri +
                      "\n\nIf that wasn't you, ignore this email.";
                await SmtpConnection.SendAsync(server, new OutgoingMail(admin.Email!, "Reset your Rigging password", body), time, new CancellationTokenSource(TimeSpan.FromSeconds(30)).Token);
                AuditLog.Add(db, "anonymous", "admin.password.recovery", $"admin {admin.UserName}: link sent", address);
                await db.SaveChangesAsync();
            }
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            LogFailed(logger, e);
        }
    }

    /// <summary>The local admin a reset link is for, while it's still good (and unused).</summary>
    public async Task<Admin?> ReadAsync(RiggingDb db, string? token, CancellationToken ct)
    {
        if (!local.Current.Recovery || token is null)
        {
            return null;
        }

        string[] parts;
        try
        {
            parts = Protector.Unprotect(token).Split('\n');
        }
        catch (CryptographicException)
        {
            return null;
        }

        if (parts is not [var idText, var stamp] || !int.TryParse(idText, out var id))
        {
            return null;
        }

        return await db.Admins.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id && a.CredentialStamp == stamp && !a.Disabled &&
            a.Status == AdminStatuses.Active && a.PasswordHash != null && !db.AdminLinks.Any(l => l.AdminId == a.Id), ct);
    }

    /// <summary>Sets the password, signs the admin out everywhere and uses up the link. False when the link is no longer good.</summary>
    public async Task<bool> ResetAsync(RiggingDb db, string? token, string password, string? address, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        if (await ReadAsync(db, token, ct) is not { } admin)
        {
            return false;
        }

        var hash = AdminPasswords.Hash(password);
        var stamp = CredentialStamps.New();
        if (await db.Admins.Where(a => a.Id == admin.Id && a.CredentialStamp == admin.CredentialStamp)
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.PasswordHash, hash).SetProperty(a => a.CredentialStamp, stamp), ct) != 1)
        {
            return false;
        }

        await AdminSessions.RevokeAllAsync(db, admin.Id, ct);
        AuditLog.Add(db, "anonymous", "admin.password.reset", $"admin {admin.UserName}, by email link", address);
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return true;
    }

    private bool Allow(int admin)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (!_sent.TryGetValue(admin, out var at))
            {
                _sent[admin] = at = [];
            }

            at.RemoveAll(t => t <= now - TimeSpan.FromHours(1));
            if (at.Count >= EmailsPerHour)
            {
                return false;
            }

            at.Add(now);
            return true;
        }
    }

    [LoggerMessage(LogLevel.Warning, "A password recovery email couldn't be sent")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
