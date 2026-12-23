using System.Globalization;
using System.Text.RegularExpressions;
using Rigging.Agent.Approvals;

namespace Rigging.Agent.Dns;

/// <summary>The agent's one Azure DNS zone, from its environment. The control plane never sees or sets these.</summary>
internal sealed partial record DnsSettings(
    string TenantId, string SubscriptionId, string ResourceGroup, string Zone, string ClientId,
    string? ClientSecretFile, string? CertificateFile, int Ttl)
{
    private const string Prefix = "RIGGING_DNS_";

    /// <summary>The settings, or why DNS is off.</summary>
    public static (DnsSettings? Settings, string? Problem) Read(Func<string, string?> variable)
    {
        string? Value(string name) => variable(Prefix + name)?.Trim() is { Length: > 0 } value ? value : null;

        var tenant = Value("TENANT_ID");
        var subscription = Value("SUBSCRIPTION_ID");
        var group = Value("RESOURCE_GROUP");
        var zone = Value("ZONE")?.TrimEnd('.').ToLowerInvariant();
        var client = Value("CLIENT_ID");
        var secret = Value("CLIENT_SECRET_FILE");
        var certificate = Value("CERTIFICATE_FILE");
        if (tenant is null && subscription is null && group is null && zone is null && client is null)
        {
            return (null, "DNS isn't set up on this host's agent (see docs/configuration.md).");
        }

        string? bad =
            tenant is null || !Plain().IsMatch(tenant) ? "TENANT_ID"
            : subscription is null || !Guid.TryParse(subscription, out _) ? "SUBSCRIPTION_ID"
            : group is null || !ResourceGroupName().IsMatch(group) ? "RESOURCE_GROUP"
            : zone is null || !DnsNames.IsHostName(zone) ? "ZONE"
            : client is null || !Guid.TryParse(client, out _) ? "CLIENT_ID"
            : (secret is null) == (certificate is null) ? "CLIENT_SECRET_FILE (or CERTIFICATE_FILE, not both)"
            : null;
        var ttl = 3600;
        if (bad is null && Value("TTL") is { } text
            && (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out ttl) || ttl is < 1 or > 86400))
        {
            bad = "TTL";
        }

        return bad is null
            ? (new DnsSettings(tenant!, subscription!, group!, zone!, client!, secret, certificate, ttl), null)
            : (null, $"DNS is off on this host's agent: check {Prefix}{bad}.");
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
    /// <exception cref="PlanException">Outside the zone, or not a name Rigging writes.</exception>
    public static string Relative(string? name, string zone)
    {
        var value = (name ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (value == zone)
        {
            throw new PlanException($"Rigging doesn't write the zone's own name, {zone}.");
        }

        if (value.EndsWith("." + zone, StringComparison.Ordinal))
        {
            value = value[..^(zone.Length + 1)];
        }
        else if (value.Contains('.', StringComparison.Ordinal))
        {
            throw new PlanException($"That name is outside the zone {zone}. Use one label, or the full name ending in .{zone}.");
        }

        return value.Length + zone.Length < 253 && value.Split('.').All(Label().IsMatch)
            ? value
            : throw new PlanException("A name uses letters, digits and hyphens only (no wildcard or underscore names).");
    }

    /// <summary>The record type and value for a target.</summary>
    /// <exception cref="PlanException">Neither an IPv4 address nor a host name.</exception>
    public static (string Type, string Target) Target(string? target)
    {
        var value = (target ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (IPv4().IsMatch(value))
        {
            return ("A", value);
        }

        return IsHostName(value)
            ? ("CNAME", value)
            : throw new PlanException("The target must be a host name (for a CNAME) or an IPv4 address (for an A record).");
    }

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z")]
    private static partial Regex Label();

    [GeneratedRegex(@"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\z")]
    private static partial Regex IPv4();
}
