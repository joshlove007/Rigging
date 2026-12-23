using System.Globalization;

namespace Rigging.Contracts;

/// <summary>
/// One of the built-in apps the Library installs. Its compose text is an embedded file in <c>Recipes/</c>, shared by
/// both sides: the agent deploys no other text.
/// </summary>
public sealed record Recipe(string Id, string Name, string Summary, int DefaultPort)
{
    public static readonly IReadOnlyList<Recipe> All =
    [
        new("uptime-kuma", "Uptime Kuma", "Watches your sites and services and tells you when one goes down.", 3001),
        new("whoami", "whoami", "A tiny web server that echoes each request, for trying things out.", 8000),
    ];

    /// <summary>The compose text for a project name and published port.</summary>
    /// <exception cref="ArgumentException">The name or port isn't usable.</exception>
    public string Compose(string project, int port)
    {
        if (!LibraryRules.IsProjectName(project))
        {
            throw new ArgumentException("Not a project name.", nameof(project));
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(port, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535);
        return Template().Replace("{{project}}", project, StringComparison.Ordinal)
            .Replace("{{port}}", port.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal);
    }

    /// <summary>
    /// Whether this is exactly a built-in recipe for that project, on any port. Anything else could name another
    /// project, or hide services from the person reading it.
    /// </summary>
    public static bool IsBuiltIn(string project, string compose) =>
        LibraryRules.IsProjectName(project) && All.Any(r => r.Matches(project, compose));

    private bool Matches(string project, string compose)
    {
        var parts = Template().Replace("{{project}}", project, StringComparison.Ordinal).Split("{{port}}");
        if (parts.Length != 2 || compose.Length <= parts[0].Length + parts[1].Length
            || !compose.StartsWith(parts[0], StringComparison.Ordinal) || !compose.EndsWith(parts[1], StringComparison.Ordinal))
        {
            return false;
        }

        return int.TryParse(compose[parts[0].Length..^parts[1].Length], NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            && port is >= 1 and <= 65535 && Compose(project, port) == compose;
    }

    private string Template()
    {
        using var stream = typeof(Recipe).Assembly.GetManifestResourceStream($"Rigging.Contracts.Library.Recipes.{Id}.yaml")!;
        using var reader = new StreamReader(stream);
        // Normalised so the hash doesn't depend on how the file was checked out.
        return reader.ReadToEnd().ReplaceLineEndings("\n");
    }

    /// <summary>The recipe's own port, or the next one up that no container on the host publishes.</summary>
    public int FreePort(InventorySnapshot? inventory)
    {
        var used = inventory?.Containers.SelectMany(c => c.Ports).Select(p => p.HostPort).ToHashSet() ?? [];
        var port = DefaultPort;
        while (used.Contains(port) && port < 65535)
        {
            port++;
        }

        return port;
    }
}
