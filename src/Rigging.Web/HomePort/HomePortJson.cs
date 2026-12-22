using System.Text.Json;

namespace Rigging.Web.HomePort;

/// <summary>
/// Reads HomePort's answers tolerantly: HomePort's admin API isn't final, so this accepts a bare array or an object
/// holding one, a few spellings per field, and ignores everything it doesn't know. Items without the required fields
/// are skipped. Everything read is untrusted text.
/// </summary>
internal static class HomePortJson
{
    private static readonly string[] ListNames = ["items", "apps", "tabs", "data", "value", "results"];

    public static List<GateApp> ParseGateApps(JsonElement root)
    {
        var apps = new List<GateApp>();
        foreach (var item in Items(root))
        {
            var upstream = Upstream(item);
            if (upstream is null)
            {
                continue;
            }

            var mode = Text(item, "mode", "access", "accessMode");
            var summary = Text(item, "summary", "ruleSummary", "accessSummary", "description");
            var health = Health(item);
            foreach (var host in Hosts(item))
            {
                apps.Add(new GateApp(host, upstream, mode, summary, health));
            }
        }

        return apps;
    }

    public static List<Tab> ParseTabs(JsonElement root)
    {
        var tabs = new List<Tab>();
        foreach (var item in Items(root))
        {
            var name = Text(item, "name", "title", "label");
            var url = Text(item, "url", "href", "link");
            if (name is null || url is null)
            {
                continue;
            }

            var category = Text(item, "category", "categoryName", "group")
                ?? (Property(item, "category") is { ValueKind: JsonValueKind.Object } c ? Text(c, "name", "title") : null);
            tabs.Add(new Tab(name, url, category));
        }

        return tabs;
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

    private static IEnumerable<JsonElement> Items(JsonElement root)
    {
        var list = root.ValueKind == JsonValueKind.Array
            ? root
            : ListNames.Select(n => Property(root, n)).FirstOrDefault(p => p?.ValueKind == JsonValueKind.Array);
        return list is { } array
            ? array.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Object)
            : [];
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
