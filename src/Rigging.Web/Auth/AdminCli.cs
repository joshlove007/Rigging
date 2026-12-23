using System.Globalization;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>
/// <c>dotnet Rigging.Web.dll admin &lt;command&gt;</c>, run on the server (in the container: <c>docker exec</c>). Local
/// (break-glass) admins: <c>create &lt;name&gt;</c> (the password comes from stdin, never the command line),
/// <c>reset-password &lt;name&gt;</c> (stdin too; refused for a linked account), <c>reset-totp &lt;name&gt;</c>. Every admin:
/// <c>list</c>, <c>disable</c>, <c>enable</c>, <c>approve</c>. External sign-in (docs/design-signin.md §7):
/// <c>link &lt;name&gt; &lt;provider&gt; &lt;subject&gt; [--issuer &lt;issuer&gt;] [--replace]</c>,
/// <c>unlink &lt;name&gt; &lt;provider&gt; [--force]</c> and <c>sso off|on</c>. Each change, its audit entry, the stamp change and
/// the end of the admin's sessions are committed together, and success is printed only after the commit. A first
/// authenticator setup needs an enrollment code, which create, reset-totp, approve and link print.
/// </summary>
internal static class AdminCli
{
    private const string Actor = "system (admin command)";

    private const string Usage =
        "Usage: admin create <name> | admin list | admin reset-password <name> | admin reset-totp <name> | " +
        "admin disable <name> | admin enable <name> | admin approve <name> | " +
        "admin link <name> <provider> <subject> [--issuer <issuer>] [--replace] | admin unlink <name> <provider> [--force] | " +
        "admin sso off|on";

    private static readonly string[] Commands =
        ["create", "list", "reset-password", "reset-totp", "disable", "enable", "approve", "link", "unlink", "sso"];

    public static bool Matches(string[] args) => args is ["admin", ..];

    public static Task<int> RunAsync(string[] args) =>
        RunAsync(args, Console.In, Console.Out, Console.Error, Console.IsInputRedirected ? null : ReadHidden);

    /// <param name="readHidden">Asks for a line without echoing it, at a terminal; null when stdin is redirected.</param>
    internal static async Task<int> RunAsync(
        string[] args, TextReader input, TextWriter output, TextWriter error, Func<string, string?>? readHidden = null)
    {
        if (args is not ["admin", var command, ..] || !Commands.Contains(command))
        {
            await error.WriteLineAsync(Usage);
            return 2;
        }

        // Settings such as --Rigging:DataPath=... may follow; everything else is the command's own words and flags. A
        // setting written without '=' would be quietly ignored (and the command run on the default database), so it's refused.
        if (args.FirstOrDefault(a => a.StartsWith("--", StringComparison.Ordinal) && !a.Contains('=', StringComparison.Ordinal) &&
                                     a.Contains(':', StringComparison.Ordinal)) is { } split)
        {
            await error.WriteLineAsync($"Write settings as {split}=<value>, with '='.");
            return 2;
        }

        var settingArgs = args.Where(IsSetting).ToArray();
        var words = args.Skip(2).Where(a => !settingArgs.Contains(a)).ToList();
        // A word the command doesn't take (perhaps a setting in another spelling) stops it before anything runs.
        if (!WordsFit(command, words))
        {
            await error.WriteLineAsync(Usage + " Settings go last, as --Section:Key=value.");
            return 2;
        }

        var builder = WebApplication.CreateBuilder(settingArgs);
        builder.Logging.ClearProviders();
        builder.AddRiggingData();
        var settings = SignInSettings.Read(builder.Configuration);
        await using var app = builder.Build();
        await app.MigrateAsync();
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var cli = new Session(db, settings, output, error);

        switch (command)
        {
            case "list":
                return await cli.ListAsync();
            case "sso":
                return words is [var state] && state is "off" or "on" ? await cli.SsoAsync(state == "off") : await Fail(error, Usage);
        }

        if (AdminNames.Normalize(words.FirstOrDefault()) is not { } name)
        {
            await error.WriteLineAsync($"Give a user name: 1 to {AdminNames.MaxLength} of a-z, 0-9, '.', '_' and '-'.");
            return 2;
        }

        var flags = words.Skip(1).ToList();
        return command switch
        {
            "create" => await cli.CreateAsync(name, input, readHidden),
            "reset-password" => await cli.ResetPasswordAsync(name, input, readHidden),
            "link" => Positional(flags) is [var provider, var subject]
                ? await cli.LinkAsync(name, provider, subject, Option(flags, "--issuer"), flags.Contains("--replace"))
                : await Fail(error, Usage),
            "unlink" => Positional(flags) is [var provider]
                ? await cli.UnlinkAsync(name, provider, flags.Contains("--force"))
                : await Fail(error, Usage),
            _ => await cli.ChangeAsync(name, command),
        };
    }

    // --Section:Key=value; a flag like --issuer=https://... isn't one, since its name has no colon.
    private static bool IsSetting(string arg) =>
        arg.StartsWith("--", StringComparison.Ordinal) && arg.IndexOf('=', StringComparison.Ordinal) is var eq && eq > 2 &&
        arg.AsSpan(2, eq - 2).Contains(':');

    private static async Task<int> Fail(TextWriter error, string message)
    {
        await error.WriteLineAsync(message);
        return 2;
    }

    private static bool WordsFit(string command, List<string> words)
    {
        var positional = Positional(words);
        // Only --issuer takes a value; the switches must be written exactly.
        var flags = words.Where(w => w.StartsWith("--", StringComparison.Ordinal))
            .Select(w => w.StartsWith("--issuer=", StringComparison.Ordinal) ? "--issuer" : w).ToList();
        return command switch
        {
            "list" => words.Count == 0,
            "sso" => words is ["off" or "on"],
            "link" => positional.Count == 3 && flags.All(f => f is "--issuer" or "--replace") &&
                      (words.IndexOf("--issuer") is var at && (at < 0 || (at + 1 < words.Count && !words[at + 1].StartsWith("--", StringComparison.Ordinal)))),
            "unlink" => positional.Count == 2 && flags.All(f => f == "--force"),
            _ => words.Count == 1,
        };
    }

    // The words that aren't flags or flag values.
    private static List<string> Positional(List<string> words)
    {
        var positional = new List<string>();
        for (var i = 0; i < words.Count; i++)
        {
            if (words[i] == "--issuer")
            {
                i++;
            }
            else if (!words[i].StartsWith("--", StringComparison.Ordinal))
            {
                positional.Add(words[i]);
            }
        }

        return positional;
    }

    private static string? Option(List<string> words, string name)
    {
        var at = words.IndexOf(name);
        return at >= 0 && at + 1 < words.Count ? words[at + 1] : words.FirstOrDefault(w => w.StartsWith(name + "=", StringComparison.Ordinal))?[(name.Length + 1)..];
    }

    private sealed class Session(RiggingDb db, SignInSettings settings, TextWriter output, TextWriter error)
    {
        public async Task<int> ChangeAsync(string name, string command)
        {
            string message;
            var now = DateTimeOffset.UtcNow;
            await using (var transaction = await db.Database.BeginTransactionAsync())
            {
                if (await FindAsync(name) is not { } admin)
                {
                    return 1;
                }

                var linked = await db.AdminLinks.AnyAsync(l => l.AdminId == admin.Id);
                if (command == "approve" && !(admin.Status == AdminStatuses.Pending || admin.TotpSecretProtected is null))
                {
                    await error.WriteLineAsync($"{name} is active and already has an authenticator; there's nothing to approve.");
                    return 1;
                }

                // Every change here is a credential change: it voids any sign-in or authenticator setup in progress.
                admin.CredentialStamp = CredentialStamps.New();
                var endSessions = true;
                switch (command)
                {
                    case "reset-totp":
                        admin.TotpSecretProtected = null;
                        admin.LastTotpStep = null;
                        // External sign-ins already under way (they don't carry the stamp) can't finish after this.
                        admin.DeauthorizedAt = now;
                        AuditLog.Add(db, Actor, "admin.totp.reset", $"admin {name}");
                        message = $"Two-factor sign-in for {name} is reset. {EnrollmentLine(admin, now)}";
                        break;
                    case "disable":
                        admin.Disabled = true;
                        admin.AuthorizedUntil = null;
                        // So an external sign-in started before this can't finish after a later enable.
                        admin.DeauthorizedAt = now;
                        await db.ApiTokens.Where(t => t.CreatedByAdminId == admin.Id && t.RevokedAt == null)
                            .ExecuteUpdateAsync(s => s.SetProperty(t => t.RevokedAt, now));
                        AuditLog.Add(db, Actor, "admin.disabled", $"admin {name}");
                        message = $"{name} is disabled, signed out everywhere, and their API tokens are revoked.";
                        break;
                    case "approve":
                        var wasPending = admin.Status == AdminStatuses.Pending;
                        admin.Status = AdminStatuses.Active;
                        AuditLog.Add(db, Actor, "admin.approved", $"admin {name}{(wasPending ? string.Empty : ", new enrollment code")}");
                        message = $"{name} is {(wasPending ? "approved" : "active")}. " +
                                  (admin.TotpSecretProtected is null ? EnrollmentLine(admin, now) : string.Empty);
                        endSessions = false;
                        break;
                    default:
                        admin.Disabled = false;
                        AuditLog.Add(db, Actor, "admin.enabled", $"admin {name}");
                        message = linked ? $"{name} can sign in again through their provider." : $"{name} can sign in again.";
                        endSessions = false;
                        break;
                }

                await db.SaveChangesAsync();
                if (endSessions)
                {
                    await AdminSessions.RevokeAllAsync(db, admin.Id, CancellationToken.None);
                }

                await transaction.CommitAsync();
            }

            await output.WriteLineAsync(message.TrimEnd());
            return 0;
        }

        public async Task<int> CreateAsync(string name, TextReader input, Func<string, string?>? readHidden)
        {
            if (await db.Admins.AnyAsync(a => a.UserName == name))
            {
                await error.WriteLineAsync($"There's already an admin called {name}.");
                return 1;
            }

            if (await ReadNewPasswordAsync(name, input, readHidden) is not { } password)
            {
                return 1;
            }

            var now = DateTimeOffset.UtcNow;
            var admin = new Admin
            {
                UserName = name,
                PasswordHash = AdminPasswords.Hash(password),
                CreatedAt = now,
                CredentialStamp = CredentialStamps.New(),
            };
            var code = EnrollmentLine(admin, now);
            db.Admins.Add(admin);
            AuditLog.Add(db, Actor, "admin.created", $"admin {name}");
            await db.SaveChangesAsync();
            await output.WriteLineAsync($"Created admin {name}. {code}");
            return 0;
        }

        public async Task<int> ResetPasswordAsync(string name, TextReader input, Func<string, string?>? readHidden)
        {
            if (await FindAsync(name) is not { } found)
            {
                return 1;
            }

            if (await LinkedProviderAsync(found.Id) is { } provider)
            {
                await error.WriteLineAsync(
                    $"{name} signs in through {provider}, so they have no Rigging password. To make them a local admin again, run " +
                    $"'admin unlink {name} {provider} --force', then reset-password, reset-totp and enable.");
                return 1;
            }

            // A new password is read before anything changes, so a typo leaves the account as it was.
            if (await ReadNewPasswordAsync(name, input, readHidden) is not { } password)
            {
                return 1;
            }

            await using (var transaction = await db.Database.BeginTransactionAsync())
            {
                if (await FindAsync(name) is not { } admin || await LinkedProviderAsync(admin.Id) is not null)
                {
                    return 1;
                }

                admin.CredentialStamp = CredentialStamps.New();
                admin.PasswordHash = AdminPasswords.Hash(password);
                admin.Origin = AdminOrigins.Local;
                AuditLog.Add(db, Actor, "admin.password.reset", $"admin {name}");
                await db.SaveChangesAsync();
                await AdminSessions.RevokeAllAsync(db, admin.Id, CancellationToken.None);
                await transaction.CommitAsync();
            }

            await output.WriteLineAsync($"The password for {name} is changed and they're signed out everywhere.");
            return 0;
        }

        public async Task<int> LinkAsync(string name, string providerId, string subject, string? issuerOption, bool replace)
        {
            if (settings.Provider(providerId) is not { } provider)
            {
                await error.WriteLineAsync($"There's no sign-in provider '{providerId}' in Rigging:SignIn:Providers.");
                return 1;
            }

            var issuer = issuerOption?.Trim() is { Length: > 0 } given ? given : provider.Issuer;
            if (issuer is null)
            {
                await error.WriteLineAsync($"Give the provider's issuer with --issuer (or set Rigging:SignIn:Providers:{providerId}:Issuer).");
                return 2;
            }

            subject = subject.Trim();
            if (subject.Length is 0 or > 256 || issuer.Length > 256)
            {
                await error.WriteLineAsync("The subject and issuer must be 1 to 256 characters.");
                return 2;
            }

            var now = DateTimeOffset.UtcNow;
            string message;
            await using (var transaction = await db.Database.BeginTransactionAsync())
            {
                var holder = await db.AdminLinks.FirstOrDefaultAsync(l => l.Provider == providerId && l.Issuer == issuer && l.Subject == subject);
                var admin = await db.Admins.FirstOrDefaultAsync(a => a.UserName == name);
                if (holder is not null && holder.AdminId != admin?.Id)
                {
                    await error.WriteLineAsync("That identity is already linked to another admin; unlink it there first.");
                    return 1;
                }

                var created = admin is null;
                if (admin is null)
                {
                    admin = new Admin
                    {
                        UserName = name,
                        Origin = AdminOrigins.Oidc(providerId),
                        CreatedAt = now,
                        CredentialStamp = CredentialStamps.New(),
                        // Only sign-ins that start after the link may use it (one under way before an unlink can't land here).
                        DeauthorizedAt = now,
                    };
                    db.Admins.Add(admin);
                    await db.SaveChangesAsync();
                }
                else
                {
                    var others = await db.AdminLinks.Where(l => l.AdminId == admin.Id && l.Provider != providerId).ToListAsync();
                    if (others.Count > 0 && !replace)
                    {
                        await error.WriteLineAsync(
                            $"{name} is linked to {others[0].Provider}. An admin uses one provider; add --replace to move them to {providerId}.");
                        return 1;
                    }

                    if (await IsLastLocalAdminAsync(admin))
                    {
                        await error.WriteLineAsync(
                            $"{name} is the last local admin with two-factor set up. Keep one for when the provider is down; create another first.");
                        return 1;
                    }

                    db.AdminLinks.RemoveRange(others);
                    if (others.Count > 0)
                    {
                        // Nothing in flight from the old provider may land, not even as a new account for the old identity.
                        admin.AuthorizedUntil = null;
                        admin.DeauthorizedAt = now;
                        foreach (var old in others)
                        {
                            await IdentityRevocations.RecordAsync(db, old.Provider, old.Issuer, old.Subject, RevocationKinds.Logout, now, CancellationToken.None);
                        }
                    }

                    admin.PasswordHash = null;
                    admin.Origin = AdminOrigins.Oidc(providerId);
                    admin.CredentialStamp = CredentialStamps.New();
                    // Only sign-ins that start after the link may use it.
                    admin.DeauthorizedAt = now;
                }

                if (holder is null)
                {
                    db.AdminLinks.Add(new AdminLink
                    {
                        AdminId = admin.Id, Provider = providerId, Issuer = issuer, Subject = subject, Grant = LinkGrants.Cli, CreatedAt = now,
                    });
                }
                else
                {
                    holder.Grant = LinkGrants.Cli;
                }

                // Linking by hand is the one way back for a deprovisioned identity.
                await db.RevokedIdentities.Where(r => r.Provider == providerId && r.Issuer == issuer && r.Subject == subject)
                    .ExecuteDeleteAsync();
                AuditLog.Add(db, Actor, "admin.linked", $"admin {name} to {providerId} subject {subject}{(created ? " (new account)" : string.Empty)}");
                message = $"{name} is linked to {providerId}; they sign in there." +
                          (admin.TotpSecretProtected is null ? " " + EnrollmentLine(admin, now) : string.Empty);
                await db.SaveChangesAsync();
                if (!created)
                {
                    await AdminSessions.RevokeAllAsync(db, admin.Id, CancellationToken.None);
                }

                await transaction.CommitAsync();
            }

            await output.WriteLineAsync(message);
            return 0;
        }

        public async Task<int> UnlinkAsync(string name, string providerId, bool force)
        {
            var now = DateTimeOffset.UtcNow;
            string message;
            await using (var transaction = await db.Database.BeginTransactionAsync())
            {
                if (await FindAsync(name) is not { } admin)
                {
                    return 1;
                }

                var links = await db.AdminLinks.Where(l => l.AdminId == admin.Id).ToListAsync();
                var removed = links.Where(l => l.Provider == providerId).ToList();
                if (removed.Count == 0)
                {
                    await error.WriteLineAsync($"{name} isn't linked to {providerId}.");
                    return 1;
                }

                var lastWayIn = removed.Count == links.Count && admin.PasswordHash is null;
                if (lastWayIn && !force)
                {
                    await error.WriteLineAsync(
                        $"That's {name}'s last way to sign in. Add --force to unlink and deprovision them (disabled, signed out, API tokens revoked).");
                    return 1;
                }

                db.AdminLinks.RemoveRange(removed);
                admin.CredentialStamp = CredentialStamps.New();
                admin.AuthorizedUntil = null;
                admin.DeauthorizedAt = now;
                if (lastWayIn)
                {
                    // Deprovisioning: as admin disable, and the identity is remembered so no new account is made for it.
                    admin.Disabled = true;
                    await db.ApiTokens.Where(t => t.CreatedByAdminId == admin.Id && t.RevokedAt == null)
                        .ExecuteUpdateAsync(s => s.SetProperty(t => t.RevokedAt, now));
                }

                // A sign-in from a removed identity that's already under way can't finish, as a new account either.
                foreach (var link in removed)
                {
                    await IdentityRevocations.RecordAsync(
                        db, link.Provider, link.Issuer, link.Subject, lastWayIn ? RevocationKinds.Deprovisioned : RevocationKinds.Logout, now, CancellationToken.None);
                }

                AuditLog.Add(db, Actor, "admin.unlinked", $"admin {name} from {providerId}{(lastWayIn ? ", deprovisioned" : string.Empty)}");
                await db.SaveChangesAsync();
                await AdminSessions.RevokeAllAsync(db, admin.Id, CancellationToken.None);
                await transaction.CommitAsync();
                message = lastWayIn
                    ? $"{name} is unlinked from {providerId} and deprovisioned: disabled, signed out everywhere, API tokens revoked."
                    : $"{name} is unlinked from {providerId} and signed out everywhere.";
            }

            await output.WriteLineAsync(message);
            return 0;
        }

        public async Task<int> SsoAsync(bool off)
        {
            var now = DateTimeOffset.UtcNow;
            int affected;
            await using (var transaction = await db.Database.BeginTransactionAsync())
            {
                await SsoSwitch.SetAsync(db, off, now, CancellationToken.None);
                var external = await db.AdminLinks.Select(l => l.AdminId).Distinct().ToListAsync();
                affected = external.Count;
                if (off)
                {
                    await db.Admins.Where(a => external.Contains(a.Id)).ExecuteUpdateAsync(s => s
                        .SetProperty(a => a.AuthorizedUntil, (DateTimeOffset?)null)
                        .SetProperty(a => a.DeauthorizedAt, now));
                    await db.AdminSessions.Where(s => external.Contains(s.AdminId) && s.RevokedAt == null)
                        .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now));
                }

                AuditLog.Add(db, Actor, off ? "signin.sso.disabled" : "signin.sso.enabled",
                    off ? $"{affected} external admins signed out" : null);
                await db.SaveChangesAsync();
                await transaction.CommitAsync();
            }

            await output.WriteLineAsync(off
                ? $"External sign-in is off. {affected} external admins are signed out and their API tokens stop. Local admins still sign in from the local network."
                : "External sign-in is on again. External admins sign in again to get access back.");
            return 0;
        }

        public async Task<int> ListAsync()
        {
            var admins = await db.Admins.OrderBy(a => a.UserName).ToListAsync();
            if (admins.Count == 0)
            {
                await output.WriteLineAsync("No admins yet. Create one with: admin create <name>");
                return 0;
            }

            var links = await db.AdminLinks.ToListAsync();
            var sso = await SsoSwitch.ReadAsync(db, CancellationToken.None);
            if (sso.Off)
            {
                await output.WriteLineAsync("External sign-in is OFF (admin sso on turns it back on).");
            }

            foreach (var admin in admins)
            {
                var mine = links.Where(l => l.AdminId == admin.Id).ToList();
                var status = admin.Disabled ? "disabled"
                    : admin.Status == AdminStatuses.Pending ? "waiting for approval"
                    : admin.TotpSecretProtected is null && mine.Count == 0 ? "two-factor not set up"
                    : "active";
                var kind = mine.Count == 0 ? "local" : string.Join(", ", mine.Select(l => $"{l.Provider} ({l.Grant})"));
                var lastSignIn = admin.LastSignInAt?.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture) ?? "never";
                await output.WriteLineAsync($"{admin.UserName,-24} {status,-22} {kind,-20} last sign-in {lastSignIn}");
            }

            foreach (var provider in settings.Providers.Values)
            {
                var mapping = provider.HasMapping ? string.Join(", ", provider.GroupMappings.Keys) : "none (only linked admins)";
                await output.WriteLineAsync($"Provider {provider.Id} ({(provider.Enabled ? "on" : "off")}): admin groups {mapping}");
            }

            return 0;
        }

        private async Task<Admin?> FindAsync(string name)
        {
            var admin = await db.Admins.FirstOrDefaultAsync(a => a.UserName == name);
            if (admin is null)
            {
                await error.WriteLineAsync($"There's no admin called {name}.");
            }

            return admin;
        }

        private async Task<string?> LinkedProviderAsync(int adminId) =>
            await db.AdminLinks.Where(l => l.AdminId == adminId).Select(l => l.Provider).FirstOrDefaultAsync();

        // Whether this is a usable local admin (enabled, with a password and an authenticator, no link) and the only one.
        private async Task<bool> IsLastLocalAdminAsync(Admin admin) =>
            !admin.Disabled && admin.PasswordHash is not null && admin.TotpSecretProtected is not null &&
            !await db.AdminLinks.AnyAsync(l => l.AdminId == admin.Id) &&
            !await db.Admins.AnyAsync(a => a.Id != admin.Id && !a.Disabled && a.PasswordHash != null && a.TotpSecretProtected != null &&
                                           !db.AdminLinks.Any(l => l.AdminId == a.Id));

        private static string EnrollmentLine(Admin admin, DateTimeOffset now) =>
            $"Their enrollment code for setting up two-factor sign-in (valid 24 hours, shown once): {EnrollmentCodes.Issue(admin, now)}";

        /// <summary>A new password from the terminal (twice, hidden) or the first line of stdin; null, with a message, if unusable.</summary>
        private async Task<string?> ReadNewPasswordAsync(string name, TextReader input, Func<string, string?>? readHidden)
        {
            string? password;
            if (readHidden is not null)
            {
                password = readHidden($"Password for {name} (at least {AdminPasswords.MinLength} characters): ");
                if (password != readHidden("Again: "))
                {
                    await error.WriteLineAsync("The two passwords don't match.");
                    return null;
                }
            }
            else
            {
                password = await input.ReadLineAsync();
            }

            if (AdminPasswords.Problem(password) is { } problem)
            {
                await error.WriteLineAsync(problem);
                return null;
            }

            return password;
        }
    }

    private static string? ReadHidden(string prompt)
    {
        Console.Write(prompt);
        var line = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                break;
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (line.Length > 0)
                {
                    line.Length--;
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                line.Append(key.KeyChar);
            }
        }

        Console.WriteLine();
        return line.ToString();
    }
}
