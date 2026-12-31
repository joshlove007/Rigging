namespace Rigging.Web.Auth;

/// <summary>
/// The identity providers Rigging knows, with their defaults (copied from HomePort's OidcPresets). <see cref="LoginClaim"/>
/// is the claim holding the provider's own login name, which names a new account. Entra's group claim is <c>roles</c>:
/// Rigging maps app roles by default.
/// </summary>
internal sealed record ProviderPreset(
    string Id, string Kind, string DefaultName, string DefaultScopes, string DefaultGroupClaim,
    string LoginClaim = "preferred_username", string? FixedIssuer = null)
{
    /// <summary>In the order Settings offers them.</summary>
    public static IReadOnlyList<ProviderPreset> All { get; } =
    [
        new("entra", "Microsoft Entra ID", "Microsoft", "openid profile email User.Read", "roles"),
        new("ship", "SHIP", "SHIP", "openid profile email groups", "groups"),
        new("synology", "Synology SSO Server", "Synology", "openid email groups", "groups", "username"),
        new("authentik", "Authentik", "Authentik", "openid profile email groups", "groups"),
        new("keycloak", "Keycloak", "Keycloak", "openid profile email", "groups"),
        new("pocketid", "Pocket ID", "PocketID", "openid profile email groups", "groups"),
        new("zitadel", "Zitadel", "Zitadel", "openid profile email urn:zitadel:iam:org:project:roles", ZitadelRoles),
        new("google", "Google", "Google", "openid profile email", "groups", "email", "https://accounts.google.com"),
    ];

    public const string ZitadelRoles = "urn:zitadel:iam:org:project:roles";

    public static ProviderPreset? Find(string? id) => All.FirstOrDefault(p => p.Id == id);
}
