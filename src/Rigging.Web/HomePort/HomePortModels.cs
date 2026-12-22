namespace Rigging.Web.HomePort;

/// <summary>
/// One route on HomePort's gate. <see cref="Host"/> is the public host name (lower case, no scheme or port);
/// <see cref="Upstream"/> is the target reduced to scheme, host, port and path (for example
/// <c>http://sonarr:8989</c>), never with user info, query or fragment. Mode and summary are HomePort's own words,
/// shown as text. A route that isn't
/// <see cref="Enabled"/> doesn't serve anything; one in <see cref="Maintenance"/> shows HomePort's maintenance page.
/// </summary>
public sealed record GateApp(
    string Host,
    string Upstream,
    string? Mode,
    string? Summary,
    GateHealth Health,
    bool Enabled = true,
    bool Maintenance = false);

public enum GateHealth { Unknown, Healthy, Unhealthy }

/// <summary>
/// A HomePort tab. <see cref="Url"/> is reduced to scheme, host, port and path (or just a path), never with user info,
/// query or fragment. A tab that isn't <see cref="Enabled"/> is hidden from everyone in HomePort.
/// </summary>
public sealed record Tab(string Name, string Url, string? Category, bool Enabled = true);

/// <summary>
/// What Rigging read from HomePort at one moment. <see cref="GateApps"/> is null when they couldn't be read fully (an
/// empty list really means "no routes"). <see cref="Tabs"/> is null when HomePort doesn't offer tabs (404) or they
/// couldn't be read fully. <see cref="GateAppsPath"/> is the endpoint that answered (HomePort serves gate apps under
/// more than one path while its admin API settles). <see cref="Problem"/> is a short sentence for people when
/// something went wrong; it never contains the token or anything HomePort sent.
/// </summary>
public sealed record HomePortSnapshot(
    IReadOnlyList<GateApp>? GateApps,
    IReadOnlyList<Tab>? Tabs,
    DateTimeOffset FetchedAt,
    string? Problem,
    string? GateAppsPath = null);
