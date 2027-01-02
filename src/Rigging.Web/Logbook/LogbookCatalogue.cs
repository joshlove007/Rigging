using System.Text.Json;
using System.Text.RegularExpressions;

namespace Rigging.Web.Logbook;

/// <summary>
/// The types Rigging sends, each with its exact shape (docs/design-events.md §4 and C5 §8): severity, subject,
/// <c>critical</c>, <c>delivered</c> and <c>data</c>. A type that isn't here passes on its envelope alone.
/// </summary>
internal static partial class LogbookCatalogue
{
    public const string HostPaired = "io.rigging.host.paired.v1";
    public const string HostRemoved = "io.rigging.host.removed.v1";
    public const string HomePortChanged = "io.rigging.homeport.changed.v1";
    public const string LogbookChanged = "io.rigging.logbook.changed.v1";
    public const string DockChanged = "io.rigging.dock.changed.v1";
    public const string DnsChanged = "io.rigging.dns.changed.v1";
    public const string AdminChanged = "io.rigging.admin.changed.v1";
    public const string BreakGlassUsed = "io.rigging.breakglass.used.v1";
    public const string ProviderChanged = "io.rigging.provider.changed.v1";
    public const string FramingChanged = "io.rigging.framing.changed.v1";
    public const string ChannelChanged = "io.rigging.channel.changed.v1";
    public const string DockerChanged = "io.rigging.docker.changed.v1";
    public const string PolicyChanged = "io.rigging.policy.changed.v1";
    public const string BreakGlassWidened = "io.rigging.breakglass.widened.v1";

    public const string Integration = "integration";
    public const string Tier0 = "tier0";

    /// <summary>The A and B types (C5 §9, rule 3) and the <c>critical</c> value each carries; no other type has one.</summary>
    public static readonly IReadOnlyDictionary<string, string> Critical = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        [HostPaired] = Integration,
        [HostRemoved] = Integration,
        [HomePortChanged] = Integration,
        [LogbookChanged] = Integration,
        [DockChanged] = Integration,
        [DnsChanged] = Integration,
        [FramingChanged] = Integration,
        [ChannelChanged] = Integration,
        [DockerChanged] = Integration,
        [PolicyChanged] = Tier0,
        [BreakGlassWidened] = Tier0,
        [AdminChanged] = Tier0,
        [BreakGlassUsed] = Tier0,
        [ProviderChanged] = Tier0,
    };

    public static bool Check(LogbookEnvelope e, JsonElement data) => e.Type switch
    {
        LogbookEnvelope.HeartbeatType => e is { Severity: "info", Subject: null, Critical: null } && Heartbeat(data),
        LogbookEnvelope.DroppedType => e is { Severity: "warning", Subject: null, Critical: null } && Dropped(data),
        // The one shared type with a subject: exactly the setting's name (C5 §8.3).
        LogbookEnvelope.WeakenedType => e is { Severity: "alert", Critical: null }
            && Members(data, ["setting", "before", "after"], "by") is { } m && Word(m["setting"]) && Word(m["before"])
            && Word(m["after"]) && Optional(m, "by") && e.Subject == m["setting"].GetString(),
        HostPaired => OfHost(e, data, Members(data, ["hostId", "hostName", "rePaired", "fingerprint", "link"])) is { } m
            && m["rePaired"].ValueKind is JsonValueKind.True or JsonValueKind.False && Is(m["fingerprint"], SixWords()),
        HostRemoved => OfHost(e, data, Members(data, ["hostId", "hostName", "by", "link"])) is { } m && Name(m["by"]),
        HomePortChanged => OfRigging(e) && Members(data, ["what", "change", "by", "link"]) is { } m && Link(m)
            && One(m["what"], "read-token", "events-token", "url", "sign-in-client") && Change(m["change"]) && Name(m["by"]),
        LogbookChanged => OfRigging(e) && Members(data, ["change", "link"], "keyId", "by") is { } m && Link(m)
            && One(m["change"], "registered", "approved", "rotated", "revoked", "disconnected")
            && (!m.TryGetValue("keyId", out var key) || Is(key, KeyId())) && Optional(m, "by"),
        DockChanged => OfRigging(e) && Members(data, ["change", "by", "link"]) is { } m && Link(m)
            && One(m["change"], "paired", "unpaired") && Name(m["by"]),
        DnsChanged => OfRigging(e) && Members(data, ["provider", "change", "by", "link"]) is { } m && Link(m)
            && Name(m["provider"]) && Change(m["change"]) && Name(m["by"]),
        AdminChanged => OfRigging(e) && Members(data, ["admin", "change", "link"], "by") is { } m && Link(m) && Name(m["admin"])
            && One(m["change"], "created", "jit-approved", "re-enabled", "link-replaced", "disabled", "deprovisioned")
            && Optional(m, "by"),
        BreakGlassUsed => OfRigging(e) && Members(data, ["kind", "admin", "client", "link"]) is { } m && Link(m)
            && One(m["kind"], "break-glass", "local-admin") && Name(m["admin"]) && Name(m["client"]),
        ProviderChanged => OfRigging(e) && Members(data, ["provider", "change", "by", "link"]) is { } m && Link(m)
            && Name(m["provider"]) && Name(m["by"])
            && One(m["change"], "added", "removed", "changed", "denied-means-deprovision", "trust-provider", "sso-off", "sso-on"),
        FramingChanged => OfRigging(e) && Members(data, ["what", "change", "link"], "by") is { } m && Link(m)
            && One(m["what"], "frame-ancestors") && Change(m["change"]) && Optional(m, "by"),
        // A channel-change type never carries "delivered" (C5 §9).
        ChannelChanged => OfRigging(e) && !e.Delivered && Members(data, ["channel", "change", "by", "link"]) is { } m && Link(m)
            && One(m["channel"], "email", "webhook", "push") && Change(m["change"]) && Name(m["by"]),
        DockerChanged => OfHost(e, data, Members(data, ["hostId", "hostName", "writePath", "by", "link"])) is { } m
            && One(m["writePath"], "enabled", "disabled", "changed") && Name(m["by"]),
        PolicyChanged => OfHost(e, data, Members(data, ["hostId", "hostName", "settings", "by", "link"])) is { } m
            && Names(m["settings"], 32) && Name(m["by"]),
        BreakGlassWidened => OfRigging(e) && Members(data, ["added", "by", "link"]) is { } m && Link(m)
            && Names(m["added"], 16) && Name(m["by"]),
        _ => true,
    };

    private static Dictionary<string, JsonElement>? Members(JsonElement data, string[] required, params string[] optional) =>
        LogbookJson.Members(data, required, optional);

    // Every A and B type of Rigging's own is an alert carrying its value.
    private static bool Of(LogbookEnvelope e) => e.Severity == "alert" && e.Critical == Critical[e.Type];

    private static bool OfRigging(LogbookEnvelope e) => Of(e) && e.Subject == "rigging";

    private static Dictionary<string, JsonElement>? OfHost(LogbookEnvelope e, JsonElement data, Dictionary<string, JsonElement>? members) =>
        members is not null && Of(e) && Is(members["hostId"], HostId()) && e.Subject == "host/" + members["hostId"].GetString()
        && Name(members["hostName"]) && Link(members) ? members : null;

    private static bool Is(JsonElement value, Regex form) => LogbookJson.Text(value) is { } text && form.IsMatch(text);

    private static bool One(JsonElement value, params string[] allowed) => LogbookJson.Text(value) is { } text && allowed.Contains(text);

    private static bool Change(JsonElement value) => One(value, "added", "changed", "removed");

    private static bool Word(JsonElement value) => LogbookJson.Text(value) is { Length: <= 64 } text && Words().IsMatch(text);

    private static bool Name(JsonElement value) =>
        LogbookJson.Text(value) is { Length: > 0 } text && text.EnumerateRunes().Count() <= 64 && LogbookParser.IsPlain(text);

    private static bool Names(JsonElement value, int most) =>
        value.ValueKind == JsonValueKind.Array && value.GetArrayLength() is var count && count >= 1 && count <= most
        && value.EnumerateArray().All(Name);

    private static bool Optional(Dictionary<string, JsonElement> members, string name) =>
        !members.TryGetValue(name, out var value) || Name(value);

    private static bool Link(Dictionary<string, JsonElement> members) =>
        LogbookJson.Text(members["link"]) is { } link && LogbookParser.IsLink(link);

    private static bool Heartbeat(JsonElement data) =>
        LogbookJson.Members(data, ["queued"]) is { } members && members["queued"].ValueKind == JsonValueKind.Number;

    private static bool Dropped(JsonElement data) =>
        LogbookJson.Members(data, ["dropped", "since"]) is { } members &&
        LogbookJson.Members(members["dropped"], ["info", "warning", "alert"]) is { } counts &&
        counts.Values.All(count => count.ValueKind == JsonValueKind.Number) &&
        counts.Values.Any(count => count.GetInt32() != 0) &&
        LogbookParser.TryTime(LogbookJson.Text(members["since"]), out _);

    [GeneratedRegex("^[a-z]+(-[a-z]+)*\\z", RegexOptions.CultureInvariant)]
    private static partial Regex Words();

    [GeneratedRegex("^[0-9a-f]{20}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex HostId();

    [GeneratedRegex("^[a-z]+( [a-z]+){5}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex SixWords();

    [GeneratedRegex("^[A-Za-z0-9_-]{22}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex KeyId();
}
