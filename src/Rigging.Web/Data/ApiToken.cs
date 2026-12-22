namespace Rigging.Web.Data;

/// <summary>
/// A named API token for <c>/api/v1</c> and <c>/mcp</c> (design §10). The token itself (<c>rg_</c> plus 32 random bytes,
/// base64url) is shown once when it's made; only its SHA-256 and its first 8 characters are kept. It acts for the admin
/// who made it and stops when that admin is disabled.
/// </summary>
public sealed class ApiToken
{
    public int Id { get; set; }

    /// <summary>What uses it, for example "Claude Code on josh-laptop".</summary>
    public required string Name { get; set; }

    /// <summary>The first 8 characters of the token (<c>rg_</c> and 5 more), shown so people can tell tokens apart.</summary>
    public required string Prefix { get; set; }

    /// <summary>Base64url SHA-256 of the whole token.</summary>
    public required string Hash { get; set; }

    /// <summary>Space-separated scopes. v0 has only <c>read</c>.</summary>
    public required string Scopes { get; set; }

    /// <summary>
    /// The addresses it may be used from: space-separated CIDR ranges (<c>192.168.1.0/24 2001:db8:1:2::/64</c>), checked
    /// against the real client address. Null: from anywhere.
    /// </summary>
    public string? AllowedNetworks { get; set; }

    public int CreatedByAdminId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? LastUsedAt { get; set; }
    public string? LastUsedAddress { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
}
