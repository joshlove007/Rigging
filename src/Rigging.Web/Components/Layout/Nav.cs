using System.Reflection;
using Microsoft.AspNetCore.Components;
using MudBlazor;

namespace Rigging.Web.Components.Layout;

/// <summary>Puts a page in the main menu. Add it to the page; there's no list to edit.</summary>
[AttributeUsage(AttributeTargets.Class)]
public sealed class MainNavAttribute(string label) : Attribute
{
    public string Label { get; } = label;

    public string Icon { get; set; } = Icons.Material.Outlined.Circle;

    public int Order { get; set; }
}

/// <summary>Puts a page in the Settings sidebar, under <see cref="Group"/>.</summary>
[AttributeUsage(AttributeTargets.Class)]
public sealed class SettingsNavAttribute(string label) : Attribute
{
    public string Label { get; } = label;

    public string Group { get; set; } = SettingsGroups.Connections;

    public string Icon { get; set; } = Icons.Material.Outlined.Circle;

    public int Order { get; set; }

    /// <summary>Never shown inside a frame, so a docked link opens it in a new tab.</summary>
    public bool TopLevelOnly { get; set; }
}

public static class SettingsGroups
{
    public const string General = "";
    public const string Connections = "Connections";
    public const string Access = "Access";
    public const string System = "System";

    public static readonly string[] Ordered = [General, Connections, Access, System];
}

public sealed record NavEntry(string Label, string Href, string Icon, int Order, string Group = "", bool TopLevelOnly = false);

/// <summary>The menus, read from the pages' attributes.</summary>
public static class Nav
{
    public static IReadOnlyList<NavEntry> Main { get; } =
    [
        .. Pages<MainNavAttribute>()
            .Select(p => new NavEntry(p.Attribute.Label, p.Href, p.Attribute.Icon, p.Attribute.Order))
            .OrderBy(e => e.Order),
    ];

    public static IReadOnlyList<NavEntry> Settings { get; } =
    [
        .. Pages<SettingsNavAttribute>()
            .Select(p => new NavEntry(p.Attribute.Label, p.Href, p.Attribute.Icon, p.Attribute.Order, p.Attribute.Group, p.Attribute.TopLevelOnly))
            // The sign-in pages belong to the sign-in feature; listed here so their menu entries don't depend on them.
            .Append(new("Users", "/settings/users", Icons.Material.Outlined.People, 5, SettingsGroups.Access, true))
            .Append(new("Sign-in", "/settings/sign-in", Icons.Material.Outlined.Login, 10, SettingsGroups.Access, true))
            .DistinctBy(e => e.Href)
            .OrderBy(e => Array.IndexOf(SettingsGroups.Ordered, e.Group))
            .ThenBy(e => e.Order),
    ];

    /// <summary>Whether a base-relative path is in the Settings section.</summary>
    public static bool InSettings(string path)
    {
        var page = path.Split('?', '#')[0].TrimEnd('/');
        return page.Equals("settings", StringComparison.OrdinalIgnoreCase) || page.StartsWith("settings/", StringComparison.OrdinalIgnoreCase)
            || page.Equals("connections", StringComparison.OrdinalIgnoreCase) || page.Equals("system", StringComparison.OrdinalIgnoreCase)
            || page.Equals("audit", StringComparison.OrdinalIgnoreCase);
    }

    // The first route without parameters is where the menu goes.
    private static IEnumerable<(TAttribute Attribute, string Href)> Pages<TAttribute>() where TAttribute : Attribute =>
        typeof(Nav).Assembly.GetTypes()
            .Select(t => (
                Attribute: t.GetCustomAttribute<TAttribute>(),
                Href: t.GetCustomAttributes<RouteAttribute>().Select(r => r.Template).Where(r => !r.Contains('{', StringComparison.Ordinal))
                    .OrderByDescending(r => r.StartsWith("/settings", StringComparison.Ordinal)).FirstOrDefault()))
            .Where(p => p.Attribute is not null && p.Href is not null)
            .Select(p => (p.Attribute!, p.Href!));
}
