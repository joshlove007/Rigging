using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using Rigging.Web.Hosting;
using Ldap_ = Rigging.Web.Auth.Ldap;

namespace Rigging.Web.Auth;

/// <summary>Where a request's client address comes from (docs/design-signin.md §7, "Break-glass, LAN-only").</summary>
internal enum ClientAddressFrom
{
    /// <summary>The TCP peer; no proxy is trusted.</summary>
    Connection,

    /// <summary>The single pass over <c>X-Forwarded-For</c> from the proxies in <c>Rigging:TrustedProxies</c>.</summary>
    Proxy,
}

/// <summary>How an OIDC provider's second factor is accepted (docs/design-signin.md §5).</summary>
internal enum TwoFactorRule
{
    /// <summary>The token must prove MFA; without proof the sign-in is refused.</summary>
    Provider,

    /// <summary>Proof from the token, or else Rigging's own TOTP.</summary>
    ProviderOrTotp,

    /// <summary>Every sign-in counts as MFA-proven (a declared difference from the profile).</summary>
    TrustProvider,
}

/// <summary>One OIDC provider from <c>Rigging:SignIn:Providers:&lt;id&gt;</c>, with its preset's defaults applied.</summary>
internal sealed record SignInProvider(
    string Id,
    bool Enabled,
    string? Preset,
    string Name,
    string? Issuer,
    string? TenantId,
    string? ClientId,
    string ClientAuth,
    string? ClientSecretFile,
    string? CertificateFile,
    IReadOnlyList<string> Scopes,
    string GroupClaim,
    IReadOnlyDictionary<string, string> GroupMappings,
    TwoFactorRule TwoFactor,
    string? TwoFactorAcr,
    IReadOnlyList<string> PinnedKeys,
    IReadOnlyList<string> TrustedAudiences,
    int RecheckHours,
    bool SignOutAtProvider,
    bool BackChannelLogout,
    bool DeniedMeansDeprovision,
    string? CertificatePasswordFile = null,
    string? SecretProtected = null,
    string? CertificateProtected = null,
    string? DiscoveryUrl = null,
    bool LinkByUserName = false,
    bool AutoCreate = true,
    DateOnly? SecretExpires = null)
{
    /// <summary>The ASP.NET authentication scheme that signs in with this provider.</summary>
    public string Scheme => "oidc-" + Id;

    /// <summary>Where the provider sends the browser back: <c>/signin/oidc/&lt;id&gt;/callback</c>.</summary>
    public string CallbackPath => $"/signin/oidc/{Id}/callback";

    /// <summary>
    /// The provider's discovery document: <see cref="DiscoveryUrl"/>, else from its issuer. Entra gets the app's id too
    /// (HomePort): an app with its own signing key is signed with a key the tenant-wide list doesn't have.
    /// </summary>
    public string? MetadataAddress => DiscoveryUrl ?? (Issuer is null ? null
        : Issuer.TrimEnd('/') + "/.well-known/openid-configuration" +
          (Preset == "entra" && ClientId is not null ? "?appid=" + Uri.EscapeDataString(ClientId) : string.Empty));

    /// <summary>Whether Rigging proves itself with a certificate's key.</summary>
    public bool UsesCertificate => ClientAuth is "certificate" or "private_key_jwt";

    /// <summary>Entra links a person by tenant and object id (<c>oid</c>), since its <c>sub</c> differs per application.</summary>
    public bool LinksByObjectId => Preset == "entra";

    /// <summary>How long a successful sign-in or renewal keeps an admin of this provider authorized.</summary>
    public TimeSpan Window => TimeSpan.FromHours(RecheckHours);

    /// <summary>Whether a person's groups decide; with no mapping only links made with the CLI sign in.</summary>
    public bool HasMapping => GroupMappings.Count > 0;

    public string Method => Data.SessionMethods.Oidc(Id);
}

/// <summary>
/// LDAP (Active Directory) sign-in: from <c>Rigging:SignIn:Ldap</c> until it's saved in Settings, then from the database.
/// <c>PdcHost</c> and <c>DecoyDn</c> aren't used yet.
/// </summary>
internal sealed record LdapSignIn(
    bool Enabled,
    IReadOnlyList<string> Hosts,
    string? PdcHost,
    string? BaseDn,
    string? DecoyDn,
    string? BindUsername,
    string? BindPasswordFile,
    IReadOnlyDictionary<string, string> GroupMappings,
    int MaxFailuresPerName,
    string? BindPasswordProtected = null,
    string DirectoryType = "activeDirectory",
    bool StartTls = false,
    string? UserPrefix = null,
    string? UserSuffix = null,
    bool DirectoryOnly = false,
    bool AutoCreate = true)
{
    /// <summary>No search account: the person is bound as <c>prefix + name + suffix</c> (HomePort's way).</summary>
    public bool DirectBind => BindUsername is null && (UserPrefix is not null || UserSuffix is not null);

    /// <summary>How long a sign-in lasts. Like OIDC while there's no background recheck.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromHours(SignInSettings.MaxRecheckHours);
}

/// <summary>
/// <c>Rigging:SignIn</c>: where the break-glass admin may be used, how the client address is found, the OIDC providers
/// and the LDAP block (docs/design-signin.md §8). Read once at startup; a mistake stops the start with a sentence that
/// says what to fix. The providers are then kept in the database (<see cref="SignInProviderStore"/>), which imports
/// these once and replaces them here whenever they're changed in Settings.
/// </summary>
internal sealed partial class SignInSettings
{
    public const string Section = "Rigging:SignIn";
    public const string AdminRole = "admin";
    public const int MaxRecheckHours = 8;
    public const int MaxOutageGraceMinutes = 60;

    /// <summary>Loopback, RFC 1918 and unique local IPv6, the default <c>LocalNetworks</c>.</summary>
    public static readonly IReadOnlyList<IPNetwork> DefaultLocalNetworks =
    [
        IPNetwork.Parse("127.0.0.0/8"), IPNetwork.Parse("::1/128"), IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("172.16.0.0/12"), IPNetwork.Parse("192.168.0.0/16"), IPNetwork.Parse("fc00::/7"),
    ];

    /// <summary>Where the local (break-glass) admin may be used; null means anywhere (<c>any</c>).</summary>
    public IReadOnlyList<IPNetwork>? LocalNetworks { get; private init; } = DefaultLocalNetworks;

    public ClientAddressFrom ClientAddressFrom { get; private init; }

    /// <summary>The OIDC providers by id, enabled or not.</summary>
    public IReadOnlyDictionary<string, SignInProvider> Providers { get; private set; } = new Dictionary<string, SignInProvider>();

    /// <summary>Swaps in the providers as they are now; readers see either the old set or the new one.</summary>
    public void UseProviders(IReadOnlyDictionary<string, SignInProvider> providers) => Providers = providers;

    public LdapSignIn Ldap { get; private set; } = new(false, [], null, null, null, null, null, new Dictionary<string, string>(), 3);

    public void UseLdap(LdapSignIn ldap) => Ldap = ldap;

    /// <summary>The one extension a deadline gets during a provider outage.</summary>
    public TimeSpan OutageGrace { get; private init; } = TimeSpan.FromMinutes(MaxOutageGraceMinutes);

    /// <summary>The provider with this id, enabled or not, or null.</summary>
    public SignInProvider? Provider(string id) => Providers.GetValueOrDefault(id);

    /// <summary>
    /// A fingerprint of what decides a sign-in through this provider: whether it's on, who it is (issuer, tenant, client),
    /// where the groups come from, its group mapping and its MFA rule. A sign-in that started under one policy can't
    /// finish under another.
    /// </summary>
    public string PolicyFor(string provider)
    {
        var text = provider == Data.AdminOrigins.Ldap
            ? $"ldap|{Ldap.Enabled}|{Ldap.BaseDn}|{string.Join(' ', Ldap.Hosts)}|{Ldap.DirectoryType}|{Ldap.StartTls}|{Ldap.UserPrefix}|{Ldap.UserSuffix}"
            : Provider(provider) is { } p
                ? $"{p.Id}|{p.Enabled}|{p.Issuer}|{p.TenantId}|{p.ClientId}|{p.GroupClaim}|{p.TwoFactor}|{p.TwoFactorAcr}|{p.DiscoveryUrl}"
                : "none";
        text += string.Concat(MappingFor(provider).OrderBy(m => m.Key, StringComparer.Ordinal).Select(m => $"|{m.Key}={m.Value}"));
        return System.Buffers.Text.Base64Url.EncodeToString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text)))[..16];
    }

    /// <summary>Whether sign-in through this provider id (or <c>ldap</c>) is switched on in the settings.</summary>
    public bool IsEnabled(string provider) =>
        provider == Data.AdminOrigins.Ldap ? Ldap.Enabled : Provider(provider) is { Enabled: true };

    /// <summary>The window that applies to an admin linked to <paramref name="provider"/>.</summary>
    public TimeSpan WindowFor(string provider) =>
        provider == Data.AdminOrigins.Ldap ? LdapSignIn.Window : Provider(provider)?.Window ?? TimeSpan.FromHours(MaxRecheckHours);

    /// <summary>The mapping for a source (a provider id, or <c>ldap</c>); empty when none.</summary>
    public IReadOnlyDictionary<string, string> MappingFor(string provider) =>
        provider == Data.AdminOrigins.Ldap ? Normalized(Ldap.GroupMappings) : Provider(provider)?.GroupMappings ?? new Dictionary<string, string>();

    // A DN is matched however it was typed (spaces around separators, ASCII case).
    private static Dictionary<string, string> Normalized(IReadOnlyDictionary<string, string> mappings)
    {
        var normalized = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (group, role) in mappings)
        {
            normalized[Ldap_.LdapNames.IsDn(group) ? Ldap_.LdapNames.NormalizeDn(group) : group] = role;
        }

        return normalized;
    }

    /// <summary>
    /// What's wrong in <c>Rigging:SignIn:Providers</c>, kept for <see cref="ThrowIfProvidersWrong"/>: once the providers are
    /// in the database, the configured ones no longer matter.
    /// </summary>
    private InvalidOperationException? ProviderError { get; init; }

    /// <exception cref="InvalidOperationException">A configured provider is wrong.</exception>
    public void ThrowIfProvidersWrong()
    {
        if (ProviderError is { } error)
        {
            throw new InvalidOperationException(error.Message, error);
        }
    }

    /// <exception cref="InvalidOperationException">A setting is wrong; the message says which and how to fix it.</exception>
    public static SignInSettings Read(IConfiguration config, bool deferProviderErrors = false)
    {
        ArgumentNullException.ThrowIfNull(config);
        var section = config.GetSection(Section);
        var proxies = TrustedProxies.Networks(config);
        var addressFrom = section["ClientAddressFrom"]?.Trim().ToLowerInvariant() switch
        {
            null or "" => proxies.Count > 0 ? ClientAddressFrom.Proxy : ClientAddressFrom.Connection,
            "connection" => proxies.Count > 0
                ? throw new InvalidOperationException(
                    $"{Section}:ClientAddressFrom is 'connection' but {TrustedProxies.Setting} is set. Use 'proxy', or remove the proxies.")
                : ClientAddressFrom.Connection,
            "proxy" => proxies.Count == 0
                ? throw new InvalidOperationException(
                    $"{Section}:ClientAddressFrom is 'proxy' but {TrustedProxies.Setting} is empty. Add your proxy's address or range.")
                : ClientAddressFrom.Proxy,
            var other => throw new InvalidOperationException(
                $"{Section}:ClientAddressFrom is '{other}'. Use 'connection' (no proxy) or 'proxy'."),
        };

        var grace = Int(section, "OutageGraceMinutes", MaxOutageGraceMinutes);
        if (grace is < 0 or > MaxOutageGraceMinutes)
        {
            throw new InvalidOperationException(
                $"{Section}:OutageGraceMinutes is {grace}; it can be 0 to {MaxOutageGraceMinutes} (the sign-in profile's limit).");
        }

        var providers = new Dictionary<string, SignInProvider>(StringComparer.Ordinal);
        InvalidOperationException? providerError = null;
        try
        {
            foreach (var child in section.GetSection("Providers").GetChildren())
            {
                var provider = ReadProvider(child);
                providers[provider.Id] = provider;
            }
        }
        catch (InvalidOperationException e) when (deferProviderErrors)
        {
            providers.Clear();
            providerError = e;
        }

        return new SignInSettings
        {
            ProviderError = providerError,
            LocalNetworks = ReadLocalNetworks(section),
            ClientAddressFrom = addressFrom,
            Providers = providers,
            Ldap = ReadLdap(section.GetSection("Ldap")),
            OutageGrace = TimeSpan.FromMinutes(grace),
        };
    }

    private static IReadOnlyList<IPNetwork>? ReadLocalNetworks(IConfigurationSection section)
    {
        var entries = Entries(section.GetSection("LocalNetworks"));
        if (entries.Count == 0)
        {
            return DefaultLocalNetworks;
        }

        if (entries.Any(e => string.Equals(e, "any", StringComparison.OrdinalIgnoreCase)))
        {
            return entries.Count == 1
                ? null
                : throw new InvalidOperationException($"{Section}:LocalNetworks is 'any' or a list of ranges, not both.");
        }

        try
        {
            return Api.TokenNetworks.Parse(string.Join(' ', entries));
        }
        catch (ArgumentException)
        {
            throw new InvalidOperationException(
                $"{Section}:LocalNetworks has an entry that isn't an address or CIDR range like 192.168.0.0/16 (or use 'any').");
        }
    }

    private static SignInProvider ReadProvider(IConfigurationSection section)
    {
        var id = section.Key;
        var where = $"{Section}:Providers:{id}";
        if (!IsProviderId(id))
        {
            throw new InvalidOperationException(
                $"'{id}' in {Section}:Providers isn't a usable provider id: use 1 to 32 of a-z, 0-9 and '-', starting with a letter, and not 'ldap'.");
        }

        var preset = section["Preset"]?.Trim().ToLowerInvariant() switch
        {
            null or "" => null,
            var given when ProviderPreset.Find(given) is not null => given,
            var other => throw new InvalidOperationException(
                $"{where}:Preset is '{other}'. Use {string.Join(", ", ProviderPreset.All.Select(p => p.Id))} or leave it out."),
        };
        var known = ProviderPreset.Find(preset);

        var twoFactor = section["TwoFactor"]?.Trim().ToLowerInvariant() switch
        {
            null or "" => preset == "entra" ? TwoFactorRule.ProviderOrTotp : TwoFactorRule.Provider,
            "provider" => TwoFactorRule.Provider,
            "provider-or-totp" => TwoFactorRule.ProviderOrTotp,
            "trust-provider" => TwoFactorRule.TrustProvider,
            var other => throw new InvalidOperationException(
                $"{where}:TwoFactor is '{other}'. Use 'provider', 'provider-or-totp' or 'trust-provider'."),
        };

        var recheck = Int(section, "RecheckHours", MaxRecheckHours);
        if (recheck is < 1 or > MaxRecheckHours)
        {
            throw new InvalidOperationException(
                $"{where}:RecheckHours is {recheck}; it can be 1 to {MaxRecheckHours} (the sign-in profile rechecks at least every 8 hours).");
        }

        var clientAuth = (Text(section, "ClientAuth") ?? (preset == "entra" ? "certificate" : "secret")).ToLowerInvariant();
        if (clientAuth is not ("secret" or "certificate" or "private_key_jwt" or "none"))
        {
            throw new InvalidOperationException($"{where}:ClientAuth is '{clientAuth}'. Use 'secret', 'certificate', 'private_key_jwt' or 'none'.");
        }

        var provider = new SignInProvider(
            Id: id,
            Enabled: Bool(section, "Enabled", false),
            Preset: preset,
            Name: Text(section, "Name") ?? id,
            Issuer: Text(section, "Issuer"),
            TenantId: Text(section, "TenantId"),
            ClientId: Text(section, "ClientId"),
            ClientAuth: clientAuth,
            ClientSecretFile: Text(section, "ClientSecretFile"),
            CertificateFile: Text(section, "CertificateFile"),
            // Entra and SHIP keep their settings' defaults as they were; the others ask for what their preset says.
            Scopes: Entries(section.GetSection("Scopes")) is { Count: > 0 } scopes ? scopes
                : known is null or { Id: "entra" or "ship" } ? ["openid", "profile", "email"] : known.DefaultScopes.Split(' '),
            GroupClaim: Text(section, "GroupClaim") ?? known?.DefaultGroupClaim ?? "groups",
            GroupMappings: ReadMappings(section.GetSection("GroupMappings"), where),
            TwoFactor: twoFactor,
            TwoFactorAcr: Text(section, "TwoFactorAcr") ?? (preset == "ship" ? "mfa" : null),
            PinnedKeys: Entries(section.GetSection("PinnedKeys")),
            TrustedAudiences: Entries(section.GetSection("TrustedAudiences")),
            RecheckHours: recheck,
            SignOutAtProvider: Bool(section, "SignOutAtProvider", true),
            BackChannelLogout: Bool(section, "BackChannelLogout", false),
            // Only R5 may turn this on, once the provider proves it answers about the hinted person only.
            DeniedMeansDeprovision: Bool(section, "DeniedMeansDeprovision", false),
            CertificatePasswordFile: Text(section, "CertificatePasswordFile"),
            DiscoveryUrl: Text(section, "DiscoveryUrl"),
            LinkByUserName: Bool(section, "LinkByUserName", false),
            AutoCreate: Bool(section, "AutoCreate", true));

        try
        {
            provider = Normalize(provider);
        }
        catch (ArgumentException)
        {
            throw new InvalidOperationException(
                $"{where}:TenantId is '{provider.TenantId}'. Use the tenant's id (a GUID from Entra's overview page), not 'common', 'organizations', 'consumers' or a domain name.");
        }

        // An enabled provider must be usable as configured: a stop at startup beats a broken sign-in button.
        if (provider.Enabled && Problem(provider) is { } problem)
        {
            throw new InvalidOperationException($"{where} is enabled but {problem}.");
        }

        return provider;
    }

    /// <summary>
    /// The tenant and issuer the way they're used: Entra's tenant as a lower-case GUID, its issuer derived from it, and
    /// written the way Entra writes it.
    /// </summary>
    /// <exception cref="ArgumentException">An Entra tenant that isn't a tenant id.</exception>
    public static SignInProvider Normalize(SignInProvider provider)
    {
        var tenant = provider.TenantId;
        if (provider.Preset == "entra" && tenant is not null)
        {
            // Only a real tenant: not common, organizations, consumers or a domain name, which would let any tenant's
            // accounts in. Written the way Entra writes it in tokens: lower case.
            tenant = Guid.TryParse(tenant, out var tenantId) && tenantId != Guid.Empty
                ? tenantId.ToString("D")
                : throw new ArgumentException("Not an Entra tenant id.", nameof(provider));
        }

        var issuer = provider.Issuer ?? (provider.Preset == "entra" && tenant is not null
            ? $"https://login.microsoftonline.com/{tenant}/v2.0"
            : ProviderPreset.Find(provider.Preset)?.FixedIssuer);
        return provider with { TenantId = tenant, Issuer = CanonicalIssuer(provider.Preset, issuer) };
    }

    /// <summary>What a provider still needs before it can sign anyone in, or null.</summary>
    public static string? Problem(SignInProvider provider) =>
        provider.ClientId is null ? "ClientId is missing"
        : provider.Preset == "entra" && provider.TenantId is null ? "TenantId is missing"
        : provider.Issuer is null ? "Issuer is missing"
        // Spelled out too: Uri reads "https:\\host" as https, but the OpenIdConnect handler refuses it on every request.
        : !provider.Issuer.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
          !Uri.TryCreate(provider.Issuer, UriKind.Absolute, out var issuer) || issuer.Scheme != Uri.UriSchemeHttps ? "Issuer must be an https address"
        : provider.DiscoveryUrl is { } discovery &&
          (!discovery.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || !Uri.TryCreate(discovery, UriKind.Absolute, out var discoveryUri) ||
           discoveryUri.Host.Length == 0) ? "DiscoveryUrl must be an https address"
        : provider.ClientAuth == "secret" && provider.ClientSecretFile is null && provider.SecretProtected is null ? "ClientSecretFile is missing"
        : provider.UsesCertificate && provider.CertificateFile is null && provider.CertificateProtected is null ? "CertificateFile is missing"
        : provider.PinnedKeys.FirstOrDefault(p => !PinFormat().IsMatch(p)) is { } pin ? $"PinnedKeys has '{pin}', which isn't an RFC 7638 SHA-256 thumbprint (43 base64url characters)"
        : null;

    /// <summary>A new, switched-off provider with its preset's defaults, as Settings adds it.</summary>
    public static SignInProvider NewProvider(string id, string? preset)
    {
        var known = ProviderPreset.Find(preset);
        return new(
            Id: id, Enabled: false, Preset: preset,
            Name: known?.DefaultName ?? id,
            Issuer: null, TenantId: null, ClientId: null,
            ClientAuth: preset == "entra" ? "certificate" : "secret",
            ClientSecretFile: null, CertificateFile: null,
            Scopes: (known?.DefaultScopes ?? "openid profile email").Split(' '),
            GroupClaim: known?.DefaultGroupClaim ?? "groups",
            GroupMappings: new Dictionary<string, string>(),
            // Homelab providers often prove no second factor, so Rigging's own code stands in for them.
            TwoFactor: preset is null or "ship" ? TwoFactorRule.Provider : TwoFactorRule.ProviderOrTotp,
            TwoFactorAcr: preset == "ship" ? "mfa" : null,
            PinnedKeys: [], TrustedAudiences: [], RecheckHours: MaxRecheckHours,
            SignOutAtProvider: true, BackChannelLogout: false, DeniedMeansDeprovision: false);
    }

    /// <summary>
    /// Whether <paramref name="id"/> can name a provider: it's part of its callback address. <c>ldap</c>, <c>local</c> and
    /// <c>page</c> are Settings pages of their own.
    /// </summary>
    public static bool IsProviderId(string id) => ProviderId().IsMatch(id) && id is not (Data.AdminOrigins.Ldap or "local" or "page");

    /// <summary>
    /// An issuer the way it's compared and stored: Entra writes its own in lower case, with the tenant as a dashed GUID,
    /// and so do the stored links (see EntraSubjects). Every other issuer stays exactly as given.
    /// </summary>
    [return: System.Diagnostics.CodeAnalysis.NotNullIfNotNull(nameof(issuer))]
    public static string? CanonicalIssuer(string? preset, string? issuer)
    {
        const string entra = "https://login.microsoftonline.com/";
        if (preset != "entra" || issuer is null || !issuer.StartsWith(entra, StringComparison.OrdinalIgnoreCase))
        {
            return issuer;
        }

        var path = issuer[entra.Length..].Split('/');
        if (Guid.TryParse(path[0], out var tenant))
        {
            path[0] = tenant.ToString("D");
        }

        return entra + string.Join('/', path).ToLowerInvariant();
    }

    private static LdapSignIn ReadLdap(IConfigurationSection section) => new(
        Enabled: Bool(section, "Enabled", false),
        Hosts: Entries(section.GetSection("Hosts")),
        PdcHost: Text(section, "PdcHost"),
        BaseDn: Text(section, "BaseDn"),
        DecoyDn: Text(section, "DecoyDn"),
        BindUsername: Text(section, "BindUsername"),
        BindPasswordFile: Text(section, "BindPasswordFile"),
        GroupMappings: ReadMappings(section.GetSection("GroupMappings"), $"{Section}:Ldap"),
        MaxFailuresPerName: Int(section, "MaxFailuresPerName", 3));

    // Keys are kept as typed: matching is ASCII-only case-insensitive (GroupMapping), never trimmed or folded here.
    private static Dictionary<string, string> ReadMappings(IConfigurationSection section, string where)
    {
        var mappings = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var child in section.GetChildren())
        {
            var role = child.Value?.Trim().ToLowerInvariant();
            if (role != AdminRole)
            {
                throw new InvalidOperationException(
                    $"{where}:GroupMappings maps '{child.Key}' to '{child.Value}'. The only role is '{AdminRole}'.");
            }

            mappings[child.Key] = role;
        }

        return mappings;
    }

    private static List<string> Entries(IConfigurationSection section) =>
    [
        .. section.GetChildren().Select(child => child.Value).Append(section.Value)
            .SelectMany(value => (value ?? string.Empty).Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)),
    ];

    private static string? Text(IConfigurationSection section, string key) =>
        section[key]?.Trim() is { Length: > 0 } value ? value : null;

    private static bool Bool(IConfigurationSection section, string key, bool fallback) =>
        Text(section, key) is { } value
            ? bool.TryParse(value, out var parsed)
                ? parsed
                : throw new InvalidOperationException($"{section.Path}:{key} is '{value}'; use true or false.")
            : fallback;

    private static int Int(IConfigurationSection section, string key, int fallback) =>
        Text(section, key) is { } value
            ? int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)
                ? parsed
                : throw new InvalidOperationException($"{section.Path}:{key} is '{value}'; give a whole number.")
            : fallback;

    [GeneratedRegex("^[a-z][a-z0-9-]{0,31}$")]
    private static partial Regex ProviderId();

    [GeneratedRegex("^[A-Za-z0-9_-]{43}$")]
    private static partial Regex PinFormat();
}
