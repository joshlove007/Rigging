using Rigging.Contracts;

namespace Rigging.Web.Status;

/// <summary>One row of the Apps page: an app's status, the name of its host and its containers as last reported.</summary>
public sealed record AppRow(AppStatus Status, string HostName, IReadOnlyList<ContainerInfo> Containers);

/// <summary>
/// The status of every app on every paired host at one moment. <see cref="Notes"/> are sentences about what's missing
/// from the picture (a host without an inventory yet, HomePort not set up).
/// </summary>
/// <param name="HostCount">Paired hosts, with or without an inventory.</param>
/// <param name="GateRoutes">
/// HomePort's gate routes in all (each address and path once), matched to an app or not; null when HomePort isn't
/// connected or its routes couldn't be read.
/// </param>
public sealed record StatusReport(
    DateTimeOffset ComputedAt,
    IReadOnlyList<AppRow> Apps,
    int HostCount,
    HomePortState HomePort,
    IReadOnlyList<string> Notes,
    int? GateRoutes = null);

/// <summary>Whether HomePort was read: <see cref="Problem"/> is a fixed sentence, never the token.</summary>
public sealed record HomePortState(bool Configured, string? Problem)
{
    public static readonly HomePortState NotConfigured = new(false, null);
}
