using System.Text.Json;

namespace Rigging.Web.HomePort;

/// <summary>A parsed list, or null and a fixed sentence when it couldn't be read fully.</summary>
internal readonly record struct Parsed<T>(List<T>? Items, string? Problem);

/// <summary>
/// Reads HomePort's admin API answers (<c>/api/admin/v1</c>): gate apps (docs/gate.md "Automating the gate" in
/// HomePort), tabs and categories (docs/admin-api.md "Tabs, categories and groups"), in their exact shapes; fields
/// Rigging doesn't use are ignored. A list is never returned in part: a route or tab it couldn't read might be the one
/// that points at an app, so "none" would then be a guess. Everything read is untrusted text.
/// </summary>
internal static class HomePortJson
{
    /// <summary>
    /// <c>{ "items": [ { "id", "host", "pathPrefix", "upstream", "mode", "enabled", "maintenance", "whoGetsIn",
    /// "health": { "status": "up|down|unknown", "statusCode" }, "owner", "ownerRef", ... } ] }</c>. An item without a
    /// usable <c>host</c>, <c>upstream</c> or a boolean <c>enabled</c> makes the whole list unreadable.
    /// </summary>
    public static Parsed<GateApp> ParseGateApps(JsonElement root)
    {
        if (Property(root, "items") is not { ValueKind: JsonValueKind.Array } items)
        {
            return new(null, "HomePort's gate apps answer has no \"items\" list.");
        }

        var apps = new List<GateApp>();
        var skipped = 0;
        foreach (var item in items.EnumerateArray())
        {
            var host = NormalizeHost(Text(item, "host"));
            var upstream = SafeUrl(Text(item, "upstream"), requirePort: true);
            var enabled = Bool(item, "enabled");
            if (item.ValueKind != JsonValueKind.Object || host is null || upstream is null || enabled is null)
            {
                skipped++;
                continue;
            }

            var health = Property(item, "health") is { ValueKind: JsonValueKind.Object } h ? h : (JsonElement?)null;
            var statusCode = health is { } hv && Int(hv, "statusCode") is { } c && c is >= 100 and <= 599 ? c : (int?)null;
            apps.Add(new GateApp(
                host,
                upstream,
                Text(item, "mode"),
                Text(item, "whoGetsIn"),
                Health(health, statusCode),
                enabled.Value,
                Bool(item, "maintenance") ?? false,
                Owner(Text(item, "owner")),
                Text(item, "ownerRef"),
                Int(item, "id"),
                PathPrefix(Text(item, "pathPrefix")),
                statusCode,
                // False when the running gate doesn't have the route (proxy off, no public URL, not loaded yet).
                health is { } served ? Bool(served, "served") ?? true : true));
        }

        return skipped == 0
            ? new(apps, null)
            : new(null, $"Rigging couldn't read {Count(skipped, "of HomePort's gate apps")} (missing or unreadable host, upstream or enabled), so routes aren't shown.");
    }

    /// <summary>
    /// HomePort's backend check. <c>up</c> means the upstream gave any HTTP answer (with its status code), so a 5xx is
    /// up to HomePort but unhealthy here, while 2xx to 4xx (a 401 behind the gate is normal) count as healthy.
    /// <c>down</c> is a connection failure or timeout; <c>unknown</c> means no check yet.
    /// </summary>
    private static GateHealth Health(JsonElement? health, int? statusCode) => health is { } h ? Text(h, "status") switch
    {
        "up" when statusCode >= 500 => GateHealth.Unhealthy,
        "up" => GateHealth.Healthy,
        "down" => GateHealth.Unhealthy,
        _ => GateHealth.Unknown,
    }
    : GateHealth.Unknown;

    private static HomePortOwner Owner(string? owner) => owner switch
    {
        "homeport" => HomePortOwner.HomePort,
        "rigging" => HomePortOwner.Rigging,
        "external" => HomePortOwner.External,
        _ => HomePortOwner.Unknown,
    };

    /// <summary>A path-mode app's prefix, kept only when it's a plain path.</summary>
    private static string? PathPrefix(string? prefix) =>
        prefix is { Length: > 1 } p && p.StartsWith('/') && !p.Any(ch => ch is '?' or '#' || char.IsWhiteSpace(ch) || char.IsControl(ch))
            ? p
            : null;

    /// <summary>
    /// <c>GET /api/admin/v1/tabs</c>: <c>{ "items": [ { "id", "name", "url", "localUrl", "categoryId", "group",
    /// "groupMax", "addToAdmin", "enabled", "owner", "ownerRef", "gatedAppId", "docked", ... } ] }</c>. An item that isn't
    /// an object, lacks an <c>id</c>, a <c>name</c> or a boolean <c>enabled</c>, or has a <c>gatedAppId</c> that's
    /// neither a number nor null makes the whole list unreadable. A tab
    /// whose address can't serve as a web address (none, templated like <c>{domain}</c>, <c>smb://</c>, a HomePort page
    /// path) is kept only when it's linked to a gate app, which matches without a URL; otherwise it's left out, as it
    /// could never match an app. <c>localUrl</c> is used when <c>url</c> isn't usable. Category names come from
    /// <paramref name="categories"/> (<c>GET /categories</c>), by <c>categoryId</c>.
    /// </summary>
    public static Parsed<Tab> ParseTabs(JsonElement root, IReadOnlyDictionary<int, string> categories)
    {
        if (Property(root, "items") is not { ValueKind: JsonValueKind.Array } items)
        {
            return new(null, "HomePort's tabs answer has no \"items\" list.");
        }

        var tabs = new List<Tab>();
        var skipped = 0;
        foreach (var item in items.EnumerateArray())
        {
            var id = Int(item, "id");
            var name = Text(item, "name");
            var enabled = Bool(item, "enabled");

            // A link that's there but isn't a number ("8" as text, 8.5) is unreadable, not "no link": read as no link,
            // the tab could match another app by its URL.
            var link = Property(item, "gatedAppId");
            var badLink = link is { ValueKind: not JsonValueKind.Null } && Int(item, "gatedAppId") is null;
            if (item.ValueKind != JsonValueKind.Object || id is null || name is null || enabled is null || badLink)
            {
                skipped++;
                continue;
            }

            var gatedAppId = Int(item, "gatedAppId");
            var url = TabUrl(Text(item, "url")) ?? TabUrl(Text(item, "localUrl"));
            if (url is null && gatedAppId is null)
            {
                continue;
            }

            tabs.Add(new Tab(
                name,
                url ?? "",
                Int(item, "categoryId") is { } categoryId && categories.TryGetValue(categoryId, out var category) ? category : null,
                enabled.Value,
                Owner(Text(item, "owner")),
                Text(item, "ownerRef"),
                gatedAppId,
                Bool(item, "docked") ?? false,
                id,
                Int(item, "group"),
                Int(item, "groupMax"),
                Bool(item, "addToAdmin") ?? false));
        }

        return skipped == 0
            ? new(tabs, null)
            : new(null, $"Rigging couldn't read {Count(skipped, "of HomePort's tabs")} (not an object, no id, name or enabled, or a gatedAppId that isn't a number), so tabs aren't shown.");
    }

    /// <summary><c>GET /api/admin/v1/categories</c>: <c>{ "items": [ { "id", "categoryId", "name", ... } ] }</c>, by <c>categoryId</c>.</summary>
    public static Dictionary<int, string>? ParseCategories(JsonElement root)
    {
        if (Property(root, "items") is not { ValueKind: JsonValueKind.Array } items)
        {
            return null;
        }

        var names = new Dictionary<int, string>();
        foreach (var item in items.EnumerateArray())
        {
            if (Int(item, "categoryId") is not { } categoryId || Text(item, "name") is not { } name)
            {
                return null;
            }

            names.TryAdd(categoryId, name);
        }

        return names;
    }

    /// <summary>A tab URL Rigging can match: an absolute http(s) URL or a path, made secret-free; null otherwise.</summary>
    private static string? TabUrl(string? value)
    {
        var text = value?.Trim();
        if (string.IsNullOrEmpty(text) || text.Contains('{', StringComparison.Ordinal) || text.Contains('}', StringComparison.Ordinal))
        {
            return null;
        }

        return text.StartsWith('/') || text.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || text.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            ? SafeUrl(text, requirePort: false)
            : null;
    }

    private static string Count(int n, string what) => n == 1 ? $"1 {what}" : $"{n} {what}";

    /// <summary>
    /// An http(s) URL with only scheme, host, port and path: user info, query and fragment are dropped, since they can
    /// carry credentials (<c>user:pw@</c>, <c>?access_token=</c>) that must never reach a status or log. A bare
    /// <c>host:port</c> means http. With <paramref name="requirePort"/> (upstreams) the port is always written out;
    /// tabs keep it only when it isn't the default. A path-only tab URL keeps just its path. Null when unreadable.
    /// </summary>
    public static string? SafeUrl(string? value, bool requirePort)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var text = value.Trim();
        if (!requirePort && text.StartsWith('/') && !text.StartsWith("//", StringComparison.Ordinal))
        {
            var end = text.IndexOfAny(['?', '#']);
            return end < 0 ? text : text[..end];
        }

        if (!Uri.TryCreate(text.Contains("://", StringComparison.Ordinal) ? text : $"http://{text}", UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            || uri.HostNameType == UriHostNameType.Unknown
            || uri.Port is <= 0 or > 65535)
        {
            return null;
        }

        var host = uri.IdnHost.Trim('[', ']').ToLowerInvariant();
        host = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]" : host;
        var port = requirePort || !uri.IsDefaultPort ? $":{uri.Port}" : "";
        var path = uri.AbsolutePath == "/" ? "" : uri.AbsolutePath;
        return $"{uri.Scheme}://{host}{port}{path}";
    }

    /// <summary>A host name from a bare name or a URL: lower case, no port, no trailing dot; null if it isn't one.</summary>
    public static string? NormalizeHost(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var text = value.Trim();
        var uri = Uri.TryCreate(text.Contains("://", StringComparison.Ordinal) ? text : $"http://{text}", UriKind.Absolute, out var u)
            ? u
            : null;
        if (uri is null || uri.HostNameType == UriHostNameType.Unknown)
        {
            return null;
        }

        return uri.IdnHost.Trim('[', ']').TrimEnd('.').ToLowerInvariant();
    }

    /// <summary>A JSON true or false; anything else (a 0/1, a string, missing) is null. HomePort's admin API writes booleans.</summary>
    private static bool? Bool(JsonElement item, string name) => Property(item, name)?.ValueKind switch
    {
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => null,
    };

    private static int? Int(JsonElement item, string name) =>
        Property(item, name) is { ValueKind: JsonValueKind.Number } n && n.TryGetInt32(out var i) ? i : null;

    private static string? Text(JsonElement item, params ReadOnlySpan<string> names)
    {
        foreach (var name in names)
        {
            if (Property(item, name) is { ValueKind: JsonValueKind.String } value && value.GetString() is { Length: > 0 } text)
            {
                return text;
            }
        }

        return null;
    }

    private static JsonElement? Property(JsonElement item, string name)
    {
        if (item.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        foreach (var property in item.EnumerateObject())
        {
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                return property.Value;
            }
        }

        return null;
    }
}
