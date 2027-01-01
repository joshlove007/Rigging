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
    private const string CliActor = "system (admin command)";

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
        // Every word the command doesn't take (perhaps a setting in another spelling) stops it before anything runs.
        if (Words.Parse(command, [.. args.Skip(2).Where(a => !settingArgs.Contains(a))]) is not { } words)
        {
            await error.WriteLineAsync(Usage + " User names are 1 to 64 of a-z, 0-9, '.', '_' and '-'. Settings go last, as --Section:Key=value.");
            return 2;
        }

        var builder = WebApplication.CreateBuilder(settingArgs);
        builder.Logging.ClearProviders();
        var settings = SignInSettings.Read(builder.Configuration, deferProviderErrors: true);
        // Without a database yet, only the configured providers exist: a bad link stops before one is made.
        var existing = File.Exists(Path.Combine(DataSetup.DataPath(builder.Configuration, builder.Environment), "rigging.db"));
        if (!existing)
        {
            settings.ThrowIfProvidersWrong();
        }

        if (command == "link" && !existing && await CheckLinkAsync(settings, words, error) is { } early)
        {
            return early;
        }

        builder.AddRiggingData();
        await using var app = builder.Build();
        await app.MigrateAsync();
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        // The providers as set up in Settings, else (not imported yet) the configured ones.
        if (await SignInProviderStore.ReadAsync(db, CancellationToken.None) is { } stored)
        {
            settings.UseProviders(stored);
        }
        else
        {
            settings.ThrowIfProvidersWrong();
        }

        if (command == "link" && existing && await CheckLinkAsync(settings, words, error) is { } refused)
        {
            return refused;
        }

        var cli = new Session(db, settings, output, error, CliActor);

        return command switch
        {
            "list" => await cli.ListAsync(),
            "sso" => await cli.SsoAsync(words.Positional[0] == "off"),
            "create" => await cli.CreateAsync(words.Name!, input, readHidden),
            "reset-password" => await cli.ResetPasswordAsync(words.Name!, input, readHidden),
            "link" => await cli.LinkAsync(words.Name!, words.Positional[0], words.Positional[1], words.Issuer, words.Replace),
            "unlink" => await cli.UnlinkAsync(words.Name!, words.Positional[0], words.Force),
            _ => await cli.ChangeAsync(words.Name!, command),
        };
    }

    private static async Task<int?> CheckLinkAsync(SignInSettings settings, Words words, TextWriter error)
    {
        if (settings.Provider(words.Positional[0]) is not { } provider)
        {
            await error.WriteLineAsync($"There's no sign-in provider '{words.Positional[0]}' (see Settings > Sign-in).");
            return 1;
        }

        if ((words.Issuer ?? provider.Issuer) is not { Length: <= 256 })
        {
            await error.WriteLineAsync("Give the provider's issuer with --issuer (or set it in Settings > Sign-in), at most 256 characters.");
            return 2;
        }

        return null;
    }

    // --Section:Key=value; a flag like --issuer=https://... isn't one, since its name has no colon.
    private static bool IsSetting(string arg) =>
        arg.StartsWith("--", StringComparison.Ordinal) && arg.IndexOf('=', StringComparison.Ordinal) is var eq && eq > 2 &&
        arg.AsSpan(2, eq - 2).Contains(':');

    /// <summary>
    /// A command's words after the command itself: the user name (normalised), the other plain words, and the flags. The
    /// one parse that both checks and runs the command, so what's accepted is exactly what runs.
    /// </summary>
    private sealed record Words(string? Name, List<string> Positional, string? Issuer, bool Replace, bool Force)
    {
        /// <summary>The parsed words, or null when the command doesn't take them.</summary>
        public static Words? Parse(string command, List<string> words)
        {
            if (command == "list")
            {
                return words.Count == 0 ? new Words(null, [], null, false, false) : null;
            }

            if (command == "sso")
            {
                return words is ["off" or "on"] ? new Words(null, words, null, false, false) : null;
            }

            if (words.Count == 0 || AdminNames.Normalize(words[0]) is not { } name)
            {
                return null;
            }

            var positional = new List<string>();
            string? issuer = null;
            bool replace = false, force = false, issuerSeen = false;
            for (var i = 1; i < words.Count; i++)
            {
                var word = words[i];
                if (word == "--issuer" || word.StartsWith("--issuer=", StringComparison.Ordinal))
                {
                    var value = word == "--issuer" ? (++i < words.Count ? words[i] : null) : word["--issuer=".Length..];
                    if (command != "link" || issuerSeen || string.IsNullOrWhiteSpace(value) || value.Trim().Length > 256 ||
                        value.StartsWith("--", StringComparison.Ordinal))
                    {
                        return null;
                    }

                    issuerSeen = true;
                    issuer = value;
                }
                else if (word == "--replace" && command == "link" && !replace)
                {
                    replace = true;
                }
                else if (word == "--force" && command == "unlink" && !force)
                {
                    force = true;
                }
                else if (word.StartsWith("--", StringComparison.Ordinal))
                {
                    return null;
                }
                else
                {
                    positional.Add(word);
                }
            }

            var expected = command switch
            {
                "link" => 2,
                "unlink" => 1,
                _ => 0,
            };
            // A provider id and a subject must be usable as written (1 to 32 and 1 to 256 characters, trimmed).
            return positional.Count == expected &&
                   (expected == 0 || positional[0].Trim() is { Length: > 0 and <= 32 }) &&
                   (expected < 2 || positional[1].Trim() is { Length: > 0 and <= 256 })
                ? new Words(name, [.. positional.Select(p => p.Trim())], issuer?.Trim(), replace, force)
                : null;
        }
    }
    /// <summary>The account changes, for the command and for Settings &gt; Users (whose admin is the audit actor).</summary>
    internal sealed class Session(RiggingDb db, SignInSettings settings, TextWriter output, TextWriter error, string actor)
    {
        private string Actor => actor;

        /// <summary>The one-time enrollment code the last change made, and the sentence of the output that holds it.</summary>
        public (string Code, string Sentence)? Enrollment { get; private set; }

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
                        admin.RecoveryCodes = null;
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
                // Giving an account a password makes it a local admin on purpose, so it's no longer waiting for approval.
                admin.Status = AdminStatuses.Active;
                AuditLog.Add(db, Actor, "admin.password.reset", $"admin {name}");
                await db.SaveChangesAsync();
                await AdminSessions.RevokeAllAsync(db, admin.Id, CancellationToken.None);
                await transaction.CommitAsync();
            }

            await output.WriteLineAsync($"The password for {name} is changed and they're signed out everywhere.");
            return 0;
        }

        /// <param name="allowed">Checked inside the link's transaction, so nothing that takes access away slips in between.</param>
        public async Task<int> LinkAsync(
            string name, string providerId, string subject, string? issuerOption, bool replace, Func<Task<bool>>? allowed = null)
        {
            if (settings.Provider(providerId) is not { } provider)
            {
                await error.WriteLineAsync($"There's no sign-in provider '{providerId}' (see Settings > Sign-in).");
                return 1;
            }

            var issuer = SignInSettings.CanonicalIssuer(provider.Preset, issuerOption?.Trim() is { Length: > 0 } given ? given : provider.Issuer);
            if (issuer is null)
            {
                await error.WriteLineAsync("Give the provider's issuer with --issuer (or set it in Settings > Sign-in).");
                return 2;
            }

            subject = subject.Trim();
            if (subject.Length is 0 or > 256 || issuer.Length > 256)
            {
                await error.WriteLineAsync("The subject and issuer must be 1 to 256 characters.");
                return 2;
            }

            if (provider.LinksByObjectId)
            {
                // Written the way sign-in writes Entra's oid (lower case, with dashes), so the link is found.
                if (!Guid.TryParse(subject, out var objectId))
                {
                    await error.WriteLineAsync("Entra links people by their Object ID: give it as a GUID (Entra admin center, Users, the user, Overview).");
                    return 2;
                }

                subject = objectId.ToString("D");
            }

            var now = DateTimeOffset.UtcNow;
            string message;
            await using (var transaction = await db.Database.BeginTransactionAsync())
            {
                if (allowed is not null && !await allowed())
                {
                    return 1;
                }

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

                    if (await AdminAccess.IsLastLocalAdminAsync(db, admin))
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

        private string EnrollmentLine(Admin admin, DateTimeOffset now)
        {
            var code = EnrollmentCodes.Issue(admin, now);
            var sentence = $"Their enrollment code for setting up two-factor sign-in (valid 24 hours, shown once): {code}";
            Enrollment = (code, sentence);
            return sentence;
        }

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
