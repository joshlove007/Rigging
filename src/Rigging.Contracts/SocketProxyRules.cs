namespace Rigging.Contracts;

/// <summary>
/// The socket proxy that stands between an agent and Docker (docs/design-host-control.md A.2): the outer fence, on the
/// host, which Rigging can't change. The one list of its rules: the command that adds a host, the lines Settings shows
/// and the agent's tests all come from here, and CI runs the real proxy with the same rules (tests/proxy-rules).
/// </summary>
public static class SocketProxyRules
{
    /// <summary>The pinned proxy CI proves the rules with.</summary>
    public const string Image =
        "wollomatic/socket-proxy:1.14.0@sha256:fead157c4de4092461267092be49c993c2e6dd296a54c89ed04b8c870016b045";

    /// <summary>The proxy's container, and the volume its socket is in.</summary>
    public const string Name = "rigging-docker-proxy";

    /// <summary>Marks a proxy the Add host command made, so it may be replaced by one with other rules.</summary>
    public const string Label = "io.rigging.proxy";

    /// <summary>
    /// CPU and memory of one container, by its full id only. Added after the first hosts were set up, so a proxy there
    /// doesn't have it until someone adds the line (<see cref="ComposeLine"/>).
    /// </summary>
    public const string Stats = @"-allowGET=(/v[\d.]+)?/containers/[a-f0-9]{64}/stats";

    /// <summary>
    /// What images, volumes and the build cache take. Added after the first hosts were set up, like any rule a host may
    /// not have yet, and shown as a line to add (<see cref="ComposeLine"/>).
    /// </summary>
    public const string DiskUsage = @"-allowGET=(/v[\d.]+)?/system/df";

    /// <summary>A rule as a line of the proxy's <c>command:</c> in a Compose file.</summary>
    public static string ComposeLine(string rule) => $"- '{rule}'";

    /// <summary>Every call the agent reads Docker with. Without the write rules, this is the whole list.</summary>
    public static readonly IReadOnlyList<string> Read =
    [
        @"-allowGET=(/v[\d.]+)?/_ping",
        @"-allowHEAD=(/v[\d.]+)?/_ping",
        @"-allowGET=(/v[\d.]+)?/version",
        @"-allowGET=(/v[\d.]+)?/info",
        DiskUsage,
        @"-allowGET=(/v[\d.]+)?/containers/json",
        @"-allowGET=(/v[\d.]+)?/containers/[a-zA-Z0-9][a-zA-Z0-9_.-]*/json",
        @"-allowGET=(/v[\d.]+)?/containers/[a-zA-Z0-9][a-zA-Z0-9_.-]*/changes",
        Stats,
        @"-allowGET=(/v[\d.]+)?/volumes/[a-zA-Z0-9][a-zA-Z0-9_.-]*",
        @"-allowGET=(/v[\d.]+)?/images/sha256:[a-f0-9]{64}/json",
        @"-allowGET=(/v[\d.]+)?/networks",
    ];

    /// <summary>What start, stop, restart and remove add.</summary>
    public static readonly IReadOnlyList<string> Write =
    [
        @"-allowPOST=(/v[\d.]+)?/containers/[a-zA-Z0-9][a-zA-Z0-9_.-]*/(start|stop|restart)",
        @"-allowDELETE=(/v[\d.]+)?/(containers|networks)/[a-zA-Z0-9][a-zA-Z0-9_.-]*",
    ];
}
