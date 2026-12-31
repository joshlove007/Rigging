using Rigging.Contracts;

namespace Rigging.Web.Status;

/// <summary>
/// Whether an inventory snapshot has every field the status needs. JSON can leave any reference null (a stored row
/// from an older or broken agent, or an agent answering with gaps), and one such container must not break the status
/// of every host, so a snapshot that fails this is treated as unreadable. So is one with two containers of the same
/// name (once Docker's leading slash is dropped): Docker never reports that, and their apps would share one id.
/// </summary>
public static class SnapshotCheck
{
    public static bool IsComplete(InventorySnapshot? snapshot) =>
        snapshot?.Containers is { } containers
        && containers.All(IsComplete)
        && containers.Select(AppGrouping.ContainerName).Distinct(StringComparer.Ordinal).Count() == containers.Count
        && (snapshot.Networks is null
            || snapshot.Networks.All(n => n is { Name: not null, Subnets: not null } && n.Subnets.All(s => s is not null)));

    private static bool IsComplete(ContainerInfo? c) =>
        c is
        {
            Id.Length: > 0,
            Name.Length: > 0,
            RestartPolicy: not null,
            Image.Reference: not null,
            Ports: not null,
            Networks: not null,
            Mounts: not null,
            LabelKeys: not null,
            AllowedLabels: not null,
            Risk.CapAdd: not null,
        }
        && c.Ports.All(p => p is { HostIp: not null, Protocol: not null })
        && c.ExposedPorts.All(p => p is { Protocol: not null })
        && c.Networks.All(n => n is { Name: not null, Aliases: not null } && n.Aliases.All(a => a is not null))
        && c.Mounts.All(m => m is { Destination: not null })
        && c.LabelKeys.All(k => k is not null)
        && c.Risk.CapAdd.All(a => a is not null)
        && (c.Risk.Unconfined?.All(u => u is not null) ?? true);
}
