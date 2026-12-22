using System.Text.Json;

namespace Rigging.Web.HomePort;

/// <summary>A parsed list, or null and a fixed sentence when it couldn't be read fully.</summary>
internal readonly record struct Parsed<T>(List<T>? Items, string? Problem);

/// <summary>
/// Reads HomePort's answers tolerantly: HomePort's admin API isn't final, so this accepts a bare array or an object
/// holding one, a few spellings per field, and ignores fields it doesn't know. But it never returns a partial list:
/// a route it couldn't read might be the one that points at an app, so "no route" would then be a guess. When no list
/// is found or any item lacks a required field, the result is null with a problem. Everything read is untrusted text.
/// </summary>
internal static class HomePortJson
{
    private static readonly string[] ListNames = ["items", "apps", "tabs", "data", "value", "results"];

    // In order of preference: the main URL first, HomePort's url_local as the fallback.
    private static readonly string[] TabUrlNames = ["url", "href", "link", "url_local", "urlLocal"];

    public static Parsed<GateApp> ParseGateApps(JsonElement root)
    {
        if (Items(root) is not { } items)
        {
            return new(null, "HomePort's gate apps answer has no list Rigging recognises.");
        }

        var apps = new List<GateApp>();
        var skipped = 0;
        foreach (var item in items)
        {
            var upstream = item.ValueKind == JsonValueKind.Object ? SafeUrl(Upstream(item), requirePort: true) : null;
            var hosts = upstream is null ? [] : Hosts(item).ToList();
            if (hosts.Count == 0)
            {
                skipped++;
                continue;
            }

            var mode = Text(item, "mode", "access", "accessMode");
            var summary = Text(item, "summary", "ruleSummary", "accessSummary", "description");
            var health = Health(item);
            var enabled = Flag(item, "enabled") ?? !(Flag(item, "disabled") ?? false);
            var maintenance = Maintenance(item);
            apps.AddRange(hosts.Select(host => new GateApp(host, upstream!, mode, summary, health, enabled, maintenance)));
        }

        return skipped == 0
            ? new(apps, null)
            : new(null, $"Rigging couldn't read {Count(skipped, "of HomePort's gate apps")} (missing or unreadable host or upstream), so routes aren't shown.");
    }

    /// <summary>
    /// Tabs are all-or-nothing only for structural problems: an item that isn't an object, or one without a name or
    /// without any URL field. A tab whose URL can't serve as a web address (empty, templated like <c>{domain}</c>,
    /// <c>smb://</c>, an internal page path) is left out silently: it could never match an app's address anyway.
    /// <c>url_local</c> is used when <c>url</c> isn't usable.
    /// </summary>
    public static Parsed<Tab> ParseTabs(JsonElement root)
    {
        if (Items(root) is not { } items)
        {
            return new(null, "HomePort's tabs answer has no list Rigging recognises.");
        }

        var categories = CategoryNames(root);
        var tabs = new List<Tab>();
        var skipped = 0;
        foreach (var item in items)
        {
            var name = Text(item, "name", "title", "label");
            var urls = TabUrlNames
                .Select(n => Property(item, n))
                .Where(p => p?.ValueKind == JsonValueKind.String)
                .Select(p => p!.Value.GetString())
                .ToList();
            if (item.ValueKind != JsonValueKind.Object || name is null || urls.Count == 0)
            {
                skipped++;
                continue;
            }

            if (urls.Select(TabUrl).FirstOrDefault(u => u is not null) is not { } url)
            {
                continue;
            }

            var category = Text(item, "category", "categoryName", "group")
                ?? (Property(item, "category") is { ValueKind: JsonValueKind.Object } c ? Text(c, "name", "title") : null)
                ?? CategoryById(item, categories);
            tabs.Add(new Tab(name, url, category, Enabled: Flag(item, "enabled") ?? !(Flag(item, "disabled") ?? false)));
        }

        return skipped == 0
            ? new(tabs, null)
            : new(null, $"Rigging couldn't read {Count(skipped, "of HomePort's tabs")} (not an object, or no name or URL), so tabs aren't shown.");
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

    private static string? CategoryById(JsonElement item, Dictionary<int, string> categories) =>
        CategoryId(item) is { } id && categories.TryGetValue(id, out var name) ? name : null;

    private static int? CategoryId(JsonElement row) =>
        (Property(row, "category_id") ?? Property(row, "categoryId")) is { ValueKind: JsonValueKind.Number } id
        && id.TryGetInt32(out var n)
            ? n
            : null;

    /// <summary>HomePort lists categories next to tabs (<c>data.categories</c>), and tabs refer to them by <c>category_id</c>.</summary>
    private static Dictionary<int, string> CategoryNames(JsonElement root)
    {
        var names = new Dictionary<int, string>();
        var holder = Property(root, "data") is { ValueKind: JsonValueKind.Object } data ? data : root;
        if (Property(holder, "categories") is { ValueKind: JsonValueKind.Array } list)
        {
            foreach (var row in list.EnumerateArray())
            {
                if (CategoryId(row) is { } id && Text(row, "category", "name") is { } name)
                {
                    names.TryAdd(id, name);
                }
            }
        }

        return names;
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

    /// <summary>The array of items, or null when the answer holds no recognisable list. Non-objects are kept so they count as unreadable.</summary>
    private static List<JsonElement>? Items(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array)
        {
            return [.. root.EnumerateArray()];
        }

        // HomePort wraps answers as { "data": { "tabs": [...], "categories": [...] } }; look one level in as well.
        var list = ListNames.Select(n => Property(root, n)).FirstOrDefault(p => p?.ValueKind == JsonValueKind.Array)
            ?? ListNames.Select(n => Property(root, n)).Where(p => p?.ValueKind == JsonValueKind.Object)
                .SelectMany(o => ListNames.Select(n => Property(o!.Value, n)))
                .FirstOrDefault(p => p?.ValueKind == JsonValueKind.Array);
        return list is { } array ? [.. array.EnumerateArray()] : null;
    }

    /// <summary>A boolean written as true/false or, as HomePort's rows do, as the number 0 or 1.</summary>
    private static bool? Flag(JsonElement item, string name) => Property(item, name) switch
    {
        { ValueKind: JsonValueKind.True } => true,
        { ValueKind: JsonValueKind.False } => false,
        { ValueKind: JsonValueKind.Number } n when n.TryGetInt32(out var i) && i is 0 or 1 => i == 1,
        _ => null,
    };

    private static bool Maintenance(JsonElement item)
    {
        if (Property(item, "maintenance") is { ValueKind: JsonValueKind.Object } obj)
        {
            return Flag(obj, "enabled") ?? Flag(obj, "active") ?? false;
        }

        return Flag(item, "maintenance") ?? Flag(item, "maintenanceMode") ?? Flag(item, "inMaintenance") ?? false;
    }

    private static IEnumerable<string> Hosts(JsonElement item)
    {
        var single = Text(item, "host", "hostname", "hostName", "domain");
        var many = Property(item, "hosts") is { ValueKind: JsonValueKind.Array } array
            ? array.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString())
            : [];
        return new[] { single }.Concat(many).Select(NormalizeHost).OfType<string>().Distinct(StringComparer.Ordinal);
    }

    private static string? Upstream(JsonElement item)
    {
        if (Text(item, "upstream", "target", "upstreamUrl", "backend") is { } text)
        {
            return text;
        }

        if ((Property(item, "upstream") ?? Property(item, "target")) is { ValueKind: JsonValueKind.Object } obj)
        {
            if (Text(obj, "url") is { } url)
            {
                return url;
            }

            var host = Text(obj, "host", "hostname");
            var port = Property(obj, "port") is { ValueKind: JsonValueKind.Number } p && p.TryGetInt32(out var n) ? n : (int?)null;
            if (host is not null && port is not null)
            {
                var scheme = Text(obj, "scheme") ?? "http";
                return $"{scheme}://{(host.Contains(':', StringComparison.Ordinal) ? $"[{host}]" : host)}:{port}";
            }
        }

        return null;
    }

    private static GateHealth Health(JsonElement item)
    {
        var value = Property(item, "health") ?? Property(item, "healthy") ?? Property(item, "status");
        if (value is { ValueKind: JsonValueKind.Object } obj)
        {
            value = Property(obj, "status") ?? Property(obj, "state") ?? Property(obj, "healthy");
        }

        return value switch
        {
            { ValueKind: JsonValueKind.True } => GateHealth.Healthy,
            { ValueKind: JsonValueKind.False } => GateHealth.Unhealthy,
            { ValueKind: JsonValueKind.String } s => s.GetString()?.Trim().ToLowerInvariant() switch
            {
                "healthy" or "up" or "ok" or "online" or "pass" or "passing" => GateHealth.Healthy,
                "unhealthy" or "down" or "error" or "offline" or "fail" or "failing" => GateHealth.Unhealthy,
                _ => GateHealth.Unknown,
            },
            _ => GateHealth.Unknown,
        };
    }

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
