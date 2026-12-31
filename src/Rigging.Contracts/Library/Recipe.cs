using System.Globalization;

namespace Rigging.Contracts;

/// <summary>
/// One of the built-in apps the Library installs. Its compose text is an embedded file in <c>Recipes/</c>, shared by
/// both sides: the agent deploys no other text.
/// </summary>
/// <param name="FirstRun">What to do, or know, before opening it to others.</param>
/// <param name="Warning">What's open to others once it's installed; shown with the install's result too.</param>
/// <param name="WarningFix">The compose lines that close it, shown under the warning.</param>
public sealed record Recipe(
    string Id, string Name, string Summary, int DefaultPort, string? FirstRun = null, string? Warning = null, string? WarningFix = null)
{
    public static readonly IReadOnlyList<Recipe> All =
    [
        new("vaultwarden", "Vaultwarden", "A password manager that works with the Bitwarden apps.", 8222,
            "It needs https, so rig it first. Then make your account, and turn sign-ups off.",
            "It installs with sign-ups on: until you turn them off, anyone who can reach it, on your home network or through a web "
            + "address you rig, can make an account. Once you have yours, open the project's compose file in Arcane, add these "
            + "lines under the vaultwarden service and redeploy. Your account and passwords are kept.",
            "    environment:\n      SIGNUPS_ALLOWED: \"false\""),
        new("immich", "Immich", "Photos and videos, with apps for your phone.", 2283,
            "Wants 4 GB of memory or more and downloads several GB. The first visitor becomes admin. Photos are kept in a "
            + "Docker volume."),
        new("forgejo", "Forgejo", "Git hosting for your own code.", 3000,
            "Finish its setup page before rigging it: whoever does becomes admin. Turn off self-registration there if it's "
            + "only for you. Git over SSH isn't set up."),
        new("actual", "Actual Budget", "Budgeting for a home or a small office.", 5006,
            "It needs https, so rig it first, and open it right away: the first visitor sets the password."),
        new("audiobookshelf", "Audiobookshelf", "Your audiobooks and podcasts.", 13378,
            "The first visitor makes the admin account, so do that before rigging it. Add books by uploading them in the app."),
        new("uptime-kuma", "Uptime Kuma", "Watches your sites and services and tells you when one goes down.", 3001,
            "The first visitor makes the admin account, so do that before rigging it."),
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
