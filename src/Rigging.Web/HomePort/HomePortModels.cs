using System.Text.Json.Serialization;

namespace Rigging.Web.HomePort;

/// <summary>
/// One app on HomePort's gate, as <c>GET /api/admin/v1/gate/apps</c> gives it. <see cref="Host"/> is the public host
/// name (lower case, no scheme or port); a path-mode app also has a <see cref="PathPrefix"/> on that host.
/// <see cref="Upstream"/> is the target reduced to scheme, host, port and path (for example <c>http://sonarr:8989</c>),
/// never with user info, query or fragment. <see cref="Mode"/> and <see cref="Summary"/> (HomePort's <c>whoGetsIn</c>)
/// are HomePort's own words, shown as text. A route that isn't <see cref="Enabled"/> doesn't serve anything; one in
/// <see cref="Maintenance"/> shows HomePort's maintenance page; one that isn't <see cref="Served"/> is set up in
/// HomePort but not in the running gate (the gate proxy is off, there's no public URL, or it isn't loaded yet).
/// <see cref="Health"/> is the gate's own check of the upstream, with the HTTP status it answered when there was one
/// (<see cref="HealthStatusCode"/>). <see cref="Owner"/> and <see cref="OwnerRef"/> say
/// who manages the route (for Rigging, its app id). <see cref="Id"/> is HomePort's id, for <c>GET /gate/apps/{id}</c>.
/// </summary>
public sealed record GateApp(
    string Host,
    string Upstream,
    string? Mode,
    string? Summary,
    GateHealth Health,
    bool Enabled = true,
    bool Maintenance = false,
    HomePortOwner Owner = HomePortOwner.Unknown,
    string? OwnerRef = null,
    int? Id = null,
    string? PathPrefix = null,
    int? HealthStatusCode = null,
    bool Served = true)
{
    /// <summary>
    /// From a HomePort other than the first. Rigging doesn't know where that one runs, so names and loopback addresses
    /// in its routes can't be matched for certain.
    /// </summary>
    [JsonIgnore]
    public bool OtherPortal { get; init; }
}

/// <summary>
/// What HomePort's check of a gate app's upstream means for the app. HomePort's <c>up</c> is any HTTP answer: a 5xx is
/// <see cref="Unhealthy"/> here (with <see cref="GateApp.HealthStatusCode"/>), 2xx to 4xx <see cref="Healthy"/>.
/// HomePort's <c>down</c> (no connection, a timeout; no status code) is <see cref="Unhealthy"/> too. <see cref="Unknown"/>:
/// not checked yet.
/// </summary>
public enum GateHealth { Unknown, Healthy, Unhealthy }

/// <summary>Who manages a gate app or tab in HomePort: people in HomePort, Rigging, or another tool.</summary>
public enum HomePortOwner
{
    Unknown,

    [JsonStringEnumMemberName("homeport")]
    HomePort,

    Rigging,

    External,
}

/// <summary>
/// A HomePort tab, as <c>GET /api/admin/v1/tabs</c> gives it. <see cref="Url"/> is its address (or, when that isn't a
/// web address, its local one) reduced to scheme, host, port and path, or just a path, never with user info, query or
/// fragment; it's empty for a tab known only by <see cref="GatedAppId"/>. A tab that isn't <see cref="Enabled"/> is
/// hidden from everyone. <see cref="GatedAppId"/> is the gate app the tab is the address of (HomePort's "This window,
/// with a HomePort bar"); <see cref="Docked"/> means a Dock app owns its address. <see cref="Group"/> and
/// <see cref="GroupMax"/> are the least and most privileged group levels that see it (0 Admin, 1 Co-Admin, 999 Guest),
/// and <see cref="AddToAdmin"/> also shows it to Admins and Co-Admins outside that range.
/// </summary>
public sealed record Tab(
    string Name,
    string Url,
    string? Category,
    bool Enabled = true,
    HomePortOwner Owner = HomePortOwner.Unknown,
    string? OwnerRef = null,
    int? GatedAppId = null,
    bool Docked = false,
    int? Id = null,
    int? Group = null,
    int? GroupMax = null,
    bool AddToAdmin = false)
{
    /// <summary>Who sees the tab, in Rigging's words ("seen by Admins and Co-Admins"); null when HomePort didn't say. Sent in the API and MCP.</summary>
    public string? WhoSees => Status.StatusColumns.WhoSees(this);
}

/// <summary>
/// What Rigging read from HomePort at one moment. <see cref="GateApps"/> is null when they couldn't be read fully (an
/// empty list really means "no routes"). <see cref="Tabs"/> is null when HomePort doesn't offer tabs yet (404) or they
/// couldn't be read fully. <see cref="Problem"/> is a short sentence for people when something went wrong; it never
/// contains the token or anything HomePort sent. <see cref="ProblemCode"/> is HomePort's stable problem code for a
/// refused gate apps request (<c>auth.scope</c>, <c>auth.token-refused</c>, ...), for the UI to match on.
/// <see cref="TabsNotOffered"/> is true only when HomePort answered the tabs request with 404, so the UI can say
/// "doesn't offer tabs yet" rather than "couldn't read tabs" (then <see cref="Tabs"/> is null and it's not a problem).
/// </summary>
public sealed record HomePortSnapshot(
    IReadOnlyList<GateApp>? GateApps,
    IReadOnlyList<Tab>? Tabs,
    DateTimeOffset FetchedAt,
    string? Problem,
    string? ProblemCode = null,
    bool TabsNotOffered = false);
