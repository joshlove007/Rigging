namespace Rigging.Web.Data;

/// <summary>Values of <see cref="Admin.Origin"/>.</summary>
public static class AdminOrigins
{
    public const string Local = "local";
    public const string Ldap = "ldap";

    public static string Oidc(string provider) => "oidc:" + provider;
}

/// <summary>Values of <see cref="Admin.Status"/>.</summary>
public static class AdminStatuses
{
    public const string Active = "active";
    public const string Pending = "pending";
}

/// <summary>Values of <see cref="AdminSession.Method"/>.</summary>
public static class SessionMethods
{
    public const string Password = "password";
    public const string Ldap = "ldap";

    public static string Oidc(string provider) => "oidc:" + provider;
}

/// <summary>Values of <see cref="AdminSession.SecondFactor"/>.</summary>
public static class SecondFactors
{
    public const string Totp = "totp";
    public const string Provider = "provider";
}

/// <summary>Values of <see cref="AdminLink.Grant"/>.</summary>
public static class LinkGrants
{
    public const string Cli = "cli";
    public const string Jit = "jit";
}

/// <summary>Values of <see cref="RevokedIdentity.Kind"/>.</summary>
public static class RevocationKinds
{
    public const string Logout = "logout";
    public const string Deprovisioned = "deprovisioned";
}
