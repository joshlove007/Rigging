namespace Rigging.Web.Alerts;

/// <summary>The kinds of event that alert the admins (adapted from HomePort's <c>SecurityEvent</c>).</summary>
internal enum AlertEvent
{
    /// <summary>An admin added, approved, re-enabled, disabled, linked or reset (tier 0).</summary>
    AdminChange,

    /// <summary>Sign-in providers or local sign-in options changed (tier 0).</summary>
    SignInChange,

    /// <summary>A host was paired or removed (tier 0).</summary>
    HostPairing,

    /// <summary>A connection's credentials, HomePort's token or a secret store's recovery key changed (tier 0).</summary>
    Credential,

    /// <summary>Where alerts go changed (tier 0, sent to the old and the new channels).</summary>
    AlertsChanged,

    /// <summary>Alerts Rigging couldn't send one by one after a stop (tier 0).</summary>
    Missed,

    /// <summary>A backup of Rigging's database failed. Not tier 0, but always on, and at most one a day.</summary>
    BackupFailed,

    /// <summary>A certificate or secret is close to expiring.</summary>
    ExpiryWarning,

    /// <summary>A container keeps restarting, ran out of memory, is unhealthy or stopped though it should run (FEAT-009).</summary>
    ContainerProblem,

    /// <summary>The public IP changed and dynamic DNS moved records, or held a move (tier 0: it changes where names point).</summary>
    PublicAddressChanged,

    Test,

    /// <summary>Something Rigging set up was changed or removed outside it (FEAT-011).</summary>
    Drift,

    /// <summary>Rigging's addresses, the sites that may frame it or the proxies it believes changed (tier 0).</summary>
    AccessChange,

    /// <summary>An app behind a VPN goes out from this network instead. Always sent.</summary>
    VpnLeak,
}

/// <summary>
/// One alert, as every channel sends it. Built only from account and host names, counts and Rigging's own words, never
/// from an audit detail or any value that could be a secret.
/// </summary>
/// <param name="ThrottleKey">At most one alert per key per <see cref="AlertSender.ThrottleWindow"/> (tier 0 isn't throttled).</param>
internal sealed record Alert(AlertEvent Event, string Title, string Text, DateTimeOffset Time, string ThrottleKey)
{
    public Guid Id { get; init; } = Guid.NewGuid();

    /// <summary>The audit entry it's about, for the watcher's checkpoint (<see cref="AlertWatcher"/>).</summary>
    public long? AuditId { get; init; }

    /// <summary>The user name of the admin a tier-0 admin change is about: they're emailed even if it disabled them.</summary>
    public string? SubjectAdmin { get; init; }

    /// <summary>
    /// The A and B lists of the Logbook design (docs/design-events.md): changes to Rigging's own trust. Always sent by
    /// Rigging directly, whatever the event switches say, and ahead of anything else.
    /// </summary>
    public bool Tier0 => IsTier0(Event);

    public static bool IsTier0(AlertEvent kind) => kind is AlertEvent.AdminChange or AlertEvent.SignInChange
        or AlertEvent.HostPairing or AlertEvent.Credential or AlertEvent.AlertsChanged or AlertEvent.Missed
        or AlertEvent.PublicAddressChanged or AlertEvent.AccessChange;

    public static string Key(AlertEvent kind) => kind switch
    {
        AlertEvent.AdminChange => "admin-change",
        AlertEvent.SignInChange => "signin-change",
        AlertEvent.HostPairing => "host-pairing",
        AlertEvent.Credential => "credential",
        AlertEvent.AlertsChanged => "alerts-changed",
        AlertEvent.Missed => "missed",
        AlertEvent.BackupFailed => "backup-failed",
        AlertEvent.ExpiryWarning => "expiry-warning",
        AlertEvent.ContainerProblem => "container-problem",
        AlertEvent.PublicAddressChanged => "public-address-changed",
        AlertEvent.Drift => "drift",
        AlertEvent.AccessChange => "access-change",
        AlertEvent.VpnLeak => "vpn-leak",
        _ => "test",
    };

    public static string Words(AlertEvent kind) => kind switch
    {
        AlertEvent.AdminChange => "Admin changes",
        AlertEvent.SignInChange => "Sign-in changes",
        AlertEvent.HostPairing => "Hosts paired or removed",
        AlertEvent.Credential => "Credentials changed",
        AlertEvent.AlertsChanged => "Alert settings changed",
        AlertEvent.Missed => "Alerts missed while Rigging was stopped",
        AlertEvent.BackupFailed => "Backups failing",
        AlertEvent.ExpiryWarning => "Certificates and secrets expiring",
        AlertEvent.ContainerProblem => "Containers crashing, out of memory, unhealthy or stopped",
        AlertEvent.PublicAddressChanged => "Public IP changed",
        AlertEvent.Drift => "Something Rigging set up was changed or removed",
        AlertEvent.AccessChange => "Address and framing changes",
        AlertEvent.VpnLeak => "An app behind a VPN going out from your home address",
        _ => "Test",
    };
}
