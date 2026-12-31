using Rigging.Agent.Inventory;

namespace Rigging.Agent.Stacks;

/// <summary>
/// Images every container write refuses, whatever the registry says (docs/design-host-control.md A.3): Rigging, its
/// agent and socket proxy, Arcane, HomePort, SHIP and Vaultwarden, plus what an admin adds in Settings > Container managers.
/// An entry with a slash (<c>vaultwarden/server</c>) matches the end of the repository; one without matches its last
/// part, as <c>AppActions.IsProtected</c> does.
/// </summary>
internal static class ProtectedImages
{
    public static readonly IReadOnlyList<string> Defaults =
    [
        "rigging", "rigging-agent", "socket-proxy", "docker-socket-proxy", "arcane", "arcane-headless",
        "homeport", "ship", "vaultwarden/server", "vaultwarden",
    ];

    public static bool IsProtected(string image, IEnumerable<string> extra) =>
        Defaults.Concat(extra).Any(entry => Matches(Repository(image), entry.ToLowerInvariant()));

    /// <summary>The repository, lower case, without registry defaults: <c>ghcr.io/immich-app/immich-server</c>.</summary>
    public static string Repository(string image) => ImageDigests.Repository(image).ToLowerInvariant();

    private static bool Matches(string repository, string entry) =>
        entry.Contains('/', StringComparison.Ordinal)
            ? repository == entry || repository.EndsWith("/" + entry, StringComparison.Ordinal)
            : repository[(repository.LastIndexOf('/') + 1)..] == entry;
}
