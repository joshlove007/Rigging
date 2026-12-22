using Rigging.Contracts;

namespace Rigging.Web.Status;

public enum AppKind { Compose, Container }

/// <summary>
/// An app found in an inventory: a compose project with its containers, or one standalone container. <see cref="Id"/>
/// is stable across snapshots (<c>compose:&lt;project&gt;</c> or <c>container:&lt;name&gt;</c>) and unique per host.
/// Names come from the containers and are untrusted text.
/// </summary>
public sealed record DiscoveredApp(string Id, string Name, AppKind Kind, IReadOnlyList<ContainerInfo> Containers);

public static class AppGrouping
{
    public static IReadOnlyList<DiscoveredApp> Group(InventorySnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        var composeApps = snapshot.Containers
            .Where(c => !string.IsNullOrEmpty(c.Compose?.Project))
            .GroupBy(c => c.Compose!.Project, StringComparer.Ordinal)
            .Select(g => new DiscoveredApp(
                $"compose:{g.Key}",
                g.Key,
                AppKind.Compose,
                [.. g.OrderBy(c => c.Compose!.Service, StringComparer.Ordinal).ThenBy(c => ContainerName(c), StringComparer.Ordinal)]));

        var standalone = snapshot.Containers
            .Where(c => string.IsNullOrEmpty(c.Compose?.Project))
            .Select(c => new DiscoveredApp($"container:{ContainerName(c)}", ContainerName(c), AppKind.Container, [c]));

        return [.. composeApps.Concat(standalone).OrderBy(a => a.Id, StringComparer.Ordinal)];
    }

    /// <summary>Docker's API puts a slash in front of container names; people don't.</summary>
    internal static string ContainerName(ContainerInfo container) => container.Name.TrimStart('/');
}
