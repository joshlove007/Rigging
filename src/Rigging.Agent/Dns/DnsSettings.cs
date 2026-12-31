using System.Globalization;
using System.Text.RegularExpressions;

namespace Rigging.Agent.Dns;

/// <summary>
/// The agent's one Azure DNS zone, from the UI or its environment (<see cref="Settings.AgentSettings"/>).
/// <see cref="ClientSecret"/> is the saved secret from the agent's secret store, or one being tried before it's saved;
/// <see cref="ClientSecretFile"/> is one from the environment.
/// </summary>
internal sealed partial record DnsSettings(
    string TenantId, string SubscriptionId, string ResourceGroup, string Zone, string ClientId,
    string? ClientSecretFile, string? CertificateFile, int Ttl, string? ClientSecret = null)
{
    private const string Prefix = "RIGGING_DNS_";

    // A record would print the secret; never let it reach a log line.
    public override string ToString() => $"DnsSettings {{ Zone = {Zone} }}";

    public static string Label(string field) => field switch
    {
        "TENANT_ID" => "tenant ID",
        "SUBSCRIPTION_ID" => "subscription ID",
        "RESOURCE_GROUP" => "resource group",
        "ZONE" => "DNS zone",
        "CLIENT_ID" => "client (application) ID",
        "TTL" => "TTL (1 to 86400 seconds)",
        _ => "client secret (or a certificate file, not both)",
    };

    public static bool IsValid(string field, string value) => field switch
    {
        "TENANT_ID" => Plain().IsMatch(value),
        "SUBSCRIPTION_ID" or "CLIENT_ID" => Guid.TryParse(value, out _),
        "RESOURCE_GROUP" => ResourceGroupName().IsMatch(value),
        "ZONE" => DnsNames.IsHostName(value),
        "TTL" => int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var ttl) && ttl is >= 1 and <= 86400,
        _ => true,
    };

    /// <summary>The settings, or why DNS is off. <paramref name="secret"/> is a client secret not yet saved.</summary>
    public static (DnsSettings? Settings, string? Problem) Read(Func<string, string?> variable, string? secret = null)
    {
        string? Value(string name) => variable(Prefix + name)?.Trim() is { Length: > 0 } value ? value : null;

        var tenant = Value("TENANT_ID");
        var subscription = Value("SUBSCRIPTION_ID");
        var group = Value("RESOURCE_GROUP");
        var zone = Value("ZONE")?.TrimEnd('.').ToLowerInvariant();
        var client = Value("CLIENT_ID");
        var secretFile = secret is null ? Value("CLIENT_SECRET_FILE") : null;
        var certificate = secret is null ? Value("CERTIFICATE_FILE") : null;
        if (tenant is null && subscription is null && group is null && zone is null && client is null)
        {
            return (null, "Azure DNS isn't set up on this host's agent.");
        }

        string? bad =
            tenant is null || !IsValid("TENANT_ID", tenant) ? "TENANT_ID"
            : subscription is null || !IsValid("SUBSCRIPTION_ID", subscription) ? "SUBSCRIPTION_ID"
            : group is null || !IsValid("RESOURCE_GROUP", group) ? "RESOURCE_GROUP"
            : zone is null || !IsValid("ZONE", zone) ? "ZONE"
            : client is null || !IsValid("CLIENT_ID", client) ? "CLIENT_ID"
            : secret is null && (secretFile is null) == (certificate is null) ? "CLIENT_SECRET"
            : Value("TTL") is { } t && !IsValid("TTL", t) ? "TTL"
            : null;
        if (bad is not null)
        {
            return (null, $"Azure DNS is off: check the {Label(bad)}.");
        }

        var ttl = Value("TTL") is { } text ? int.Parse(text, CultureInfo.InvariantCulture) : 3600;
        return (new DnsSettings(tenant!, subscription!, group!, zone!, client!, secretFile, certificate, ttl, secret), null);
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9.-]*\z")]
    private static partial Regex Plain();

    [GeneratedRegex(@"^[A-Za-z0-9_()-][A-Za-z0-9_().-]{0,89}\z")]
    private static partial Regex ResourceGroupName();
}

/// <summary>What Rigging will write: plain host names inside the zone, and IPv4 addresses or host names as targets.</summary>
internal static partial class DnsNames
{
    public static bool IsHostName(string value) =>
        value.Length <= 253 && value.Contains('.', StringComparison.Ordinal) && value.Split('.').All(Label().IsMatch)
        && !value[(value.LastIndexOf('.') + 1)..].All(char.IsAsciiDigit);

    /// <summary>
    /// The record name relative to the zone, from a single label or a full name ending in the zone. The apex,
    /// wildcards and underscore names (such as <c>_acme-challenge</c>) are never written.
    /// </summary>
    /// <exception cref="AgentRefusal">Outside the zone, or not a name Rigging writes.</exception>
    public static string Relative(string? name, string zone)
    {
        var value = (name ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (value == zone)
        {
            throw new AgentRefusal($"Rigging doesn't write the zone's own name, {zone}.");
        }

        if (value.EndsWith("." + zone, StringComparison.Ordinal))
        {
            value = value[..^(zone.Length + 1)];
        }
        else if (value.Contains('.', StringComparison.Ordinal))
        {
            throw new AgentRefusal($"That name is outside the zone {zone}. Use one label, or the full name ending in .{zone}.");
        }

        return value.Length + zone.Length < 253 && value.Split('.').All(Label().IsMatch)
            ? value
            : throw new AgentRefusal("A name uses letters, digits and hyphens only (no wildcard or underscore names).");
    }

    /// <summary>
    /// The relative name for <c>dns.follow</c>: like <see cref="Relative"/>, but the zone itself is <c>@</c> and a
    /// wildcard (<c>*</c> or <c>*.label</c>) is allowed, since following only ever rewrites an existing A record.
    /// </summary>
    /// <exception cref="AgentRefusal">Outside the zone, or not a valid name.</exception>
    public static string FollowName(string? name, string zone)
    {
        var value = (name ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (value == zone || value == "@")
        {
            return "@";
        }

        if (value == "*." + zone || value == "*")
        {
            return "*";
        }

        if (value.StartsWith("*.", StringComparison.Ordinal))
        {
            var under = Relative(value[2..], zone);
            return "*." + under;
        }

        return Relative(value, zone);
    }

    /// <summary>The one underscore label Rigging writes: DNS-01's, only while issuing a certificate (C26).</summary>
    public const string AcmeLabel = "_acme-challenge";

    /// <summary>
    /// The DNS-01 challenge record's name relative to the zone for <paramref name="name"/> (the apex or a plain host name
    /// in the zone, never a wildcard or an underscore name): <c>_acme-challenge</c> or <c>_acme-challenge.app</c>. The
    /// only path to an underscore name; <see cref="Relative"/> still refuses them everywhere else. Approved by Josh on
    /// 2026-12-31 (docs/security-model.md).
    /// </summary>
    /// <exception cref="AgentRefusal">Outside the zone, or not a plain name.</exception>
    public static string AcmeChallenge(string? name, string zone)
    {
        var value = (name ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (value == zone)
        {
            return AcmeLabel;
        }

        if (!value.EndsWith("." + zone, StringComparison.Ordinal))
        {
            throw new AgentRefusal($"That name is outside the zone {zone}.");
        }

        return $"{AcmeLabel}.{Relative(value, zone)}";
    }

    /// <summary>The record type and value for a target.</summary>
    /// <exception cref="AgentRefusal">Neither an IPv4 address nor a host name.</exception>
    public static (string Type, string Target) Target(string? target)
    {
        var value = (target ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (IPv4().IsMatch(value))
        {
            return ("A", value);
        }

        return IsHostName(value)
            ? ("CNAME", value)
            : throw new AgentRefusal("The target must be a host name (for a CNAME) or an IPv4 address (for an A record).");
    }

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z")]
    private static partial Regex Label();

    [GeneratedRegex(@"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\z")]
    private static partial Regex IPv4();
}
