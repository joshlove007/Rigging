using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Rigging.Web.Audit;
using Rigging.Web.Auth.Ldap;
using Rigging.Web.Data;
using Rigging.Web.Hosting;

namespace Rigging.Web.Auth;

/// <summary>
/// The sign-in providers as set up in Settings, kept in the database (adapted from HomePort). The providers from
/// <c>Rigging:SignIn:Providers</c> are imported once, on the first start that has any; from then on the database wins.
/// Every change takes effect at once: the providers in <see cref="SignInSettings"/> and their OpenIdConnect schemes are
/// swapped, and turning a provider off, deleting it or pointing it elsewhere signs out everyone who came through it.
/// Client secrets and generated certificates are encrypted with Data Protection.
/// </summary>
internal sealed partial class SignInProviderStore(
    SignInSettings settings,
    IServiceScopeFactory scopes,
    IDataProtectionProvider protection,
    IAuthenticationSchemeProvider schemes,
    IOptionsMonitorCache<OpenIdConnectOptions> optionsCache,
    OidcBackchannel backchannel,
    OidcKeyNotes keyNotes,
    PublicUrl publicUrl,
    TimeProvider time,
    ILogger<SignInProviderStore> logger) : IDisposable
{
    public const string ImportedKey = "signin.providers-imported";
    public const string AutoKey = "signin.auto-provider";
    public const string SecretPurpose = "Rigging.Settings.SignInProviderSecret";
    public const string CertificatePurpose = "Rigging.Settings.SignInProviderCertificate";
    public const string LdapKey = "signin.ldap";
    private const string Prefix = "signin.provider.";

    private static readonly JsonSerializerOptions Json = new() { Converters = { new JsonStringEnumConverter() } };

    private readonly SemaphoreSlim _gate = new(1, 1);

    public void Dispose() => _gate.Dispose();

    /// <summary>The providers in the database, or null when none were ever imported or saved.</summary>
    public static async Task<Dictionary<string, SignInProvider>?> ReadAsync(RiggingDb db, CancellationToken ct)
    {
        if (!await db.Settings.AsNoTracking().AnyAsync(s => s.Key == ImportedKey, ct))
        {
            return null;
        }

        var rows = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith(Prefix)).Select(s => s.Value).ToListAsync(ct);
        return rows.Select(value => JsonSerializer.Deserialize<SignInProvider>(value!, Json)!)
            .ToDictionary(p => p.Id, StringComparer.Ordinal);
    }

    /// <summary>At startup: imports the configured providers the first time, then switches to the database's.</summary>
    public async Task LoadAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var configured = settings.Providers;
        await UseStoredLdapAsync(db, ct);
        if (await ReadAsync(db, ct) is not { } stored)
        {
            settings.ThrowIfProvidersWrong();
            if (configured.Count > 0)
            {
                foreach (var provider in configured.Values)
                {
                    await PutAsync(db, Prefix + provider.Id, JsonSerializer.Serialize(provider, Json), ct);
                }

                await PutAsync(db, ImportedKey, "true", ct);
                AuditLog.Add(db, AuditLog.System, "settings.signin.imported", string.Join(", ", configured.Keys));
                await db.SaveChangesAsync(ct);
                LogImported(logger, string.Join(", ", configured.Keys));
            }

            await ApplyAsync(configured);
            return;
        }

        foreach (var id in configured.Keys.Where(id => !stored.ContainsKey(id)))
        {
            LogIgnored(logger, id);
        }

        await ApplyAsync(stored);
    }

    /// <summary>The provider the sign-in page goes straight to, when that's set and the provider is on.</summary>
    public async Task<string?> AutoProviderAsync(RiggingDb db, CancellationToken ct)
    {
        var id = (await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == AutoKey, ct))?.Value;
        return id is not null && settings.Provider(id) is { Enabled: true } ? id : null;
    }

    public async Task SetAutoAsync(string? id, string actor, string? address, CancellationToken ct = default)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        await ChangeAsync(async (db, _) =>
        {
            await PutAsync(db, AutoKey, id, ct);
            AuditLog.Add(db, actor, "settings.signin.auto", id ?? "off", address);
            return null;
        }, ct);
    }

    /// <summary>
    /// Adds or changes a provider. The secret and certificate fields of <paramref name="draft"/> are ignored: they stay as
    /// stored unless <paramref name="secret"/> gives a new client secret. Returns why nothing was saved, or null.
    /// </summary>
    public async Task<string?> SaveAsync(SignInProvider draft, string? secret, bool create, string actor, string? address, CancellationToken ct = default)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(draft);
        if (!SignInSettings.IsProviderId(draft.Id))
        {
            return "The id is 1 to 32 of a-z, 0-9 and '-', starting with a letter, and not 'ldap'.";
        }

        try
        {
            draft = SignInSettings.Normalize(draft);
        }
        catch (ArgumentException)
        {
            return "The tenant ID is the GUID from Entra's overview page, not 'common', 'organizations' or a domain name.";
        }

        return await ChangeAsync(async (db, providers) =>
        {
            providers.TryGetValue(draft.Id, out var old);
            if (create && old is not null)
            {
                return $"There's already a provider with the id {draft.Id}.";
            }

            if (!create && old is null)
            {
                return "This provider was deleted.";
            }

            var next = draft with
            {
                SecretProtected = old?.SecretProtected,
                ClientSecretFile = old?.ClientSecretFile,
                CertificateProtected = old?.CertificateProtected,
                CertificateFile = old?.CertificateFile,
                CertificatePasswordFile = old?.CertificatePasswordFile,
            };
            // A secret belongs to the provider it was given for: it never goes to another address.
            var moved = old?.Issuer is not null && (old.Issuer != next.Issuer || old.DiscoveryUrl != next.DiscoveryUrl);
            if (moved)
            {
                next = next with { SecretProtected = null, ClientSecretFile = null };
            }

            if (!string.IsNullOrWhiteSpace(secret))
            {
                next = next with { SecretProtected = protection.CreateProtector(SecretPurpose).Protect(secret.Trim()), ClientSecretFile = null };
            }

            if (next.Enabled)
            {
                if (!publicUrl.IsConfigured)
                {
                    return "Set Rigging's public address on Settings > Address and framing before turning a provider on: the provider sends people back to it.";
                }

                if (SignInSettings.Problem(next) is { } problem)
                {
                    return problem switch
                    {
                        "ClientSecretFile is missing" => moved ? "Enter the client secret again: the provider's address changed." : "Enter the client secret.",
                        "CertificateFile is missing" => "Create a certificate first (and upload it to the provider), then turn the provider on.",
                        _ => $"It can't be turned on yet: {problem}.",
                    };
                }
            }

            if (old is { Enabled: true } && (!next.Enabled || next.Issuer != old.Issuer || next.DiscoveryUrl != old.DiscoveryUrl || next.ClientId != old.ClientId))
            {
                await EndAccessAsync(db, next.Id, SessionMethods.Oidc(next.Id), ct);
            }

            await PutAsync(db, Prefix + next.Id, JsonSerializer.Serialize(next, Json), ct);
            providers[next.Id] = next;
            AuditLog.Add(db, actor, "settings.signin.provider",
                $"{next.Id}: {(create ? "added" : "saved")}, {(next.Enabled ? "on" : "off")}{(string.IsNullOrWhiteSpace(secret) ? "" : ", new client secret")}", address);
            return null;
        }, ct);
    }

    public async Task<string?> DeleteAsync(string id, string actor, string? address, CancellationToken ct = default)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        return await ChangeAsync(async (db, providers) =>
        {
            if (!providers.Remove(id))
            {
                return null;
            }

            await EndAccessAsync(db, id, SessionMethods.Oidc(id), ct);
            await db.Settings.Where(s => s.Key == Prefix + id).ExecuteDeleteAsync(ct);
            await db.Settings.Where(s => s.Key == AutoKey && s.Value == id).ExecuteDeleteAsync(ct);
            AuditLog.Add(db, actor, "settings.signin.provider", $"{id}: deleted", address);
            return null;
        }, ct);
    }

    /// <summary>Makes a new certificate for the provider and uses it. Its public part has to be uploaded to the provider.</summary>
    public async Task<string?> CreateCertificateAsync(string id, string actor, string? address, CancellationToken ct = default)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        return await ChangeAsync(async (db, providers) =>
        {
            if (!providers.TryGetValue(id, out var provider))
            {
                return "This provider was deleted.";
            }

            var pfx = EntraCertificate.CreatePfx(time.GetUtcNow());
            using var certificate = EntraCertificate.Load(pfx);
            var next = provider with
            {
                ClientAuth = "certificate",
                CertificateProtected = Convert.ToBase64String(protection.CreateProtector(CertificatePurpose).Protect(pfx)),
                CertificateFile = null,
                CertificatePasswordFile = null,
            };
            await PutAsync(db, Prefix + id, JsonSerializer.Serialize(next, Json), ct);
            providers[id] = next;
            AuditLog.Add(db, actor, "settings.signin.certificate", $"{id}: new certificate {certificate.Thumbprint}", address);
            return null;
        }, ct);
    }

    /// <summary>
    /// Saves LDAP sign-in. The stored password file is kept from the current settings; <paramref name="password"/>, when
    /// given, replaces the search account's password. Returns why nothing was saved, or null.
    /// </summary>
    public async Task<string?> SaveLdapAsync(LdapSignIn draft, string? password, string actor, string? address, CancellationToken ct = default)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        return await ChangeAsync(async (db, _) =>
        {
            var old = settings.Ldap;
            var next = draft with { BindPasswordFile = old.BindPasswordFile, BindPasswordProtected = old.BindPasswordProtected };
            var moved = old.Hosts.Count > 0 && !SameServers(old, next);
            // The password never goes to a server it wasn't given for.
            if (moved)
            {
                next = next with { BindPasswordFile = null, BindPasswordProtected = null };
            }

            if (!string.IsNullOrEmpty(password))
            {
                next = next with { BindPasswordProtected = protection.CreateProtector(DirectorySignIn.BindPasswordPurpose).Protect(password), BindPasswordFile = null };
            }

            if (next.Hosts.Count > 0 && LdapSettings.From(next.Hosts, next.StartTls) is null)
            {
                return next.StartTls ? "With StartTLS, servers are like ldap://dc.example.com (port 389 unless given)."
                    : "Servers are LDAPS only, like ldaps://dc.example.com (port 636 unless given).";
            }

            if (next.DirectoryType is not ("activeDirectory" or "openLdap" or "freeIpa"))
            {
                return "Choose Active Directory, OpenLDAP or FreeIPA.";
            }

            if (next.Enabled)
            {
                var missing = next.Hosts.Count == 0 ? "Add a server."
                    : next.BaseDn is null ? "Enter the base DN."
                    : next.DirectBind ? (next.GroupMappings.Count == 0 ? "Add the group whose members are admins." : null)
                    : next.BindUsername is null ? "Enter the search account, or a bind prefix or suffix."
                    : next.BindPasswordProtected is null && next.BindPasswordFile is null
                        ? moved ? "Enter the search account's password again: the server changed." : "Enter the search account's password."
                    : next.GroupMappings.Count == 0 ? "Add the group whose members are admins."
                    : null;
                if (missing is not null)
                {
                    return missing;
                }
            }

            if (old.Enabled && (!next.Enabled || moved || next.BaseDn != old.BaseDn || next.StartTls != old.StartTls ||
                                next.DirectoryType != old.DirectoryType || next.UserPrefix != old.UserPrefix || next.UserSuffix != old.UserSuffix))
            {
                await EndAccessAsync(db, AdminOrigins.Ldap, SessionMethods.Ldap, ct);
            }

            await PutAsync(db, LdapKey, JsonSerializer.Serialize(next, Json), ct);
            AuditLog.Add(db, actor, "settings.signin.ldap",
                $"saved, {(next.Enabled ? "on" : "off")}{(string.IsNullOrEmpty(password) ? "" : ", new search account password")}", address);
            return null;
        }, ct);
    }

    private static bool SameServers(LdapSignIn a, LdapSignIn b) => a.Hosts.SequenceEqual(b.Hosts, StringComparer.OrdinalIgnoreCase);

    /// <summary>Binds with the search account, as the form has it, to check the server, certificate and password.</summary>
    public async Task<(bool Ok, string Message)> TestLdapAsync(LdapSignIn draft, string? password, LdapGateway gateway, CancellationToken ct)
    {
        if (LdapSettings.From(draft.Hosts, draft.StartTls, draft.DirectoryType) is not { } server)
        {
            return (false, "Enter a server first.");
        }

        if (draft.DirectBind)
        {
            var reached = await gateway.BindAsync(server, string.Empty, string.Empty, null, ct);
            // Only an answer to the bind itself proves the server, TLS and certificate are right.
            return reached.Status is LdapBindStatus.Ok or LdapBindStatus.InvalidCredentials
                ? (true, $"{reached.Server} answered and its certificate checks out. Save, then test a sign-in.")
                : (false, $"{reached.Status}: {reached.Error} (A directory that refuses anonymous binds can still work: save, then test a sign-in.)");
        }

        if (draft.BindUsername is null)
        {
            return (false, "Enter the search account, or a bind prefix or suffix.");
        }

        // One snapshot, so the stored password stays with the servers it was checked against.
        var stored = settings.Ldap;
        var secret = !string.IsNullOrEmpty(password) ? password
            : SameServers(draft, stored) ? DirectorySignIn.BindPassword(stored, protection)
            : null;
        if (secret is null)
        {
            return (false, "Enter the search account's password to test this server.");
        }

        var result = await gateway.BindAsync(server, draft.BindUsername, secret, null, ct);
        return result.Status == LdapBindStatus.Ok
            ? (true, $"{result.Server} answered, its certificate checks out and the account signed in.")
            : (false, $"{result.Status}: {result.Error}");
    }

    /// <summary>The provider's certificate with its private key, from the database or its file, or null.</summary>
    public X509Certificate2? Certificate(SignInProvider provider)
    {
        try
        {
            return provider.CertificateProtected is not null || provider.CertificateFile is not null
                ? ClientCredentials.LoadCertificate(provider, protection)
                : null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>Reads the provider's discovery document and says whether sign-in can use it.</summary>
    public async Task<(bool Ok, string Message)> TestAsync(SignInProvider draft, CancellationToken ct)
    {
        try
        {
            draft = SignInSettings.Normalize(draft);
        }
        catch (ArgumentException)
        {
            return (false, "The tenant ID isn't a GUID.");
        }

        if (!Uri.TryCreate(draft.MetadataAddress, UriKind.Absolute, out var address) || address.Scheme != Uri.UriSchemeHttps)
        {
            return (false, draft.Preset == "entra" ? "Enter the tenant ID first." : "Enter the issuer, an https address, first.");
        }

        try
        {
            using var client = new HttpClient(backchannel.Handler, disposeHandler: false) { Timeout = OidcBackchannel.Timeout };
            if (draft.Preset == "ship")
            {
                using var response = await client.GetAsync(address, HttpCompletionOption.ResponseHeadersRead, ct);
                if (ShipSignIn.Problem(response.StatusCode, draft.Issuer!) is { } problem)
                {
                    return (false, problem);
                }
            }
            var configuration = await OpenIdConnectConfigurationRetriever.GetAsync(
                address.AbsoluteUri, new HttpDocumentRetriever(client) { RequireHttps = true }, ct);
            return configuration.Issuer == draft.Issuer
                ? (true, "The provider answered, and its issuer matches.")
                : (false, $"The provider says its issuer is {configuration.Issuer}; use exactly that.");
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            return (false, $"{address.AbsoluteUri} couldn't be read.");
        }
    }

    private async Task<string?> ChangeAsync(
        Func<RiggingDb, Dictionary<string, SignInProvider>, Task<string?>> change, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            Dictionary<string, SignInProvider> providers;
            await using (var transaction = await db.Database.BeginTransactionAsync(ct))
            {
                providers = await ReadAsync(db, ct) ?? new(settings.Providers, StringComparer.Ordinal);
                if (await change(db, providers) is { } refused)
                {
                    return refused;
                }

                await PutAsync(db, ImportedKey, "true", ct);
                await db.SaveChangesAsync(ct);
                await transaction.CommitAsync(ct);
            }

            await ApplyAsync(providers);
            await UseStoredLdapAsync(db, ct);
            return null;
        }
        finally
        {
            _gate.Release();
        }
    }

    // LDAP stays as configured until it's saved in Settings.
    private async Task UseStoredLdapAsync(RiggingDb db, CancellationToken ct)
    {
        if ((await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == LdapKey, ct))?.Value is { } value)
        {
            settings.UseLdap(JsonSerializer.Deserialize<LdapSignIn>(value, Json)!);
        }
    }

    private async Task PutAsync(RiggingDb db, string key, string? value, CancellationToken ct)
    {
        var row = await db.Settings.FindAsync([key], ct);
        if (row is null)
        {
            db.Settings.Add(row = new Setting { Key = key });
        }

        row.Value = value;
        row.UpdatedAt = time.GetUtcNow();
    }

    // Sessions through the provider end at once, and attempts already under way can't finish: the SSO generation moves on,
    // which also covers people with no account yet and survives the provider being deleted.
    private async Task EndAccessAsync(RiggingDb db, string id, string method, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        await SsoSwitch.SetAsync(db, (await SsoSwitch.ReadAsync(db, ct)).Off, now, ct);
        await db.AdminSessions.Where(s => s.Method == method && s.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now), ct);
        await db.Admins.Where(a => db.AdminLinks.Any(l => l.AdminId == a.Id && l.Provider == id))
            .ExecuteUpdateAsync(s => s
                .SetProperty(a => a.AuthorizedUntil, (DateTimeOffset?)null)
                .SetProperty(a => a.DeauthorizedAt, now), ct);
    }

    private async Task ApplyAsync(IReadOnlyDictionary<string, SignInProvider> providers)
    {
        var wanted = providers.Values.Where(p => p.Enabled).ToDictionary(p => p.Scheme, StringComparer.Ordinal);
        var current = (await schemes.GetAllSchemesAsync()).Select(s => s.Name).Where(n => n.StartsWith("oidc-", StringComparison.Ordinal)).ToList();
        foreach (var name in current.Where(n => !wanted.ContainsKey(n)))
        {
            schemes.RemoveScheme(name);
        }

        var before = settings.Providers;
        settings.UseProviders(providers);
        foreach (var provider in before.Values.Concat(providers.Values))
        {
            optionsCache.TryRemove(provider.Scheme);
            keyNotes.Forget(provider.Id);
        }

        foreach (var provider in wanted.Values.Where(p => !current.Contains(p.Scheme)))
        {
            schemes.AddScheme(new AuthenticationScheme(provider.Scheme, provider.Name, typeof(OpenIdConnectHandler)));
        }
    }

    [LoggerMessage(LogLevel.Information, "Imported the sign-in providers {Providers} from the settings; change them in Settings > Sign-in from now on")]
    private static partial void LogImported(ILogger logger, string providers);

    [LoggerMessage(LogLevel.Warning, "Rigging:SignIn:Providers:{Provider} is ignored: sign-in providers are set up in Settings > Sign-in now")]
    private static partial void LogIgnored(ILogger logger, string provider);
}
