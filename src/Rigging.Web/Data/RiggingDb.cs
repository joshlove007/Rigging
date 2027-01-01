using Microsoft.EntityFrameworkCore;

namespace Rigging.Web.Data;

/// <summary>
/// The control plane's database (docs/design.md §3). It never holds infrastructure credentials or app secrets. The
/// HomePort token and TOTP secrets are stored encrypted with ASP.NET Data Protection, whose keys live in
/// <c>&lt;data&gt;/keys</c>, outside the database.
/// </summary>
public sealed class RiggingDb(DbContextOptions<RiggingDb> options) : DbContext(options)
{
    public DbSet<Admin> Admins => Set<Admin>();
    public DbSet<AdminSession> AdminSessions => Set<AdminSession>();
    public DbSet<AgentHost> Hosts => Set<AgentHost>();
    public DbSet<PairingCode> PairingCodes => Set<PairingCode>();
    public DbSet<InventoryRecord> Inventories => Set<InventoryRecord>();
    public DbSet<Setting> Settings => Set<Setting>();
    public DbSet<AuditEntry> Audit => Set<AuditEntry>();
    public DbSet<ApiToken> ApiTokens => Set<ApiToken>();
    public DbSet<AdminLink> AdminLinks => Set<AdminLink>();
    public DbSet<RevokedIdentity> RevokedIdentities => Set<RevokedIdentity>();
    public DbSet<LogbookOutboxEntry> LogbookOutbox => Set<LogbookOutboxEntry>();

    // SQLite can't compare or order DateTimeOffset in SQL, so every one is stored as UTC ticks (an integer). Queries
    // like "sessions not yet expired" then run in the database, and ordering by time is correct.
    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        configurationBuilder.Properties<DateTimeOffset>().HaveConversion<UtcTicksConverter>();
        configurationBuilder.Properties<DateTimeOffset?>().HaveConversion<UtcTicksConverter>();
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Admin>().HasIndex(a => a.UserName).IsUnique();
        modelBuilder.Entity<AdminSession>().HasIndex(s => s.AdminId);
        // Removed hosts keep their row for history, so only active hosts need unique names.
        modelBuilder.Entity<AgentHost>().HasIndex(h => h.Name).IsUnique().HasFilter("\"Removed\" = 0");

        // Two codes that can still be used never share an id; a used code's id may be handed out again.
        modelBuilder.Entity<PairingCode>().HasIndex(c => c.PublicId).IsUnique()
            .HasFilter("\"PublicId\" IS NOT NULL AND \"UsedAt\" IS NULL");
        // The lookup reads used codes too (to say a code was already used), which the filtered index can't serve.
        modelBuilder.Entity<PairingCode>().HasIndex(c => c.PublicId, "IX_PairingCodes_PublicId_Lookup");
        // The Audit page reads newest first, a page at a time.
        modelBuilder.Entity<AuditEntry>().HasIndex(a => new { a.At, a.Id });
        modelBuilder.Entity<ApiToken>().HasIndex(t => t.Prefix);
        modelBuilder.Entity<ApiToken>().HasIndex(t => t.Hash).IsUnique();
        // One person (issuer and subject at a provider) is linked to one admin at most.
        modelBuilder.Entity<AdminLink>().HasIndex(l => new { l.Provider, l.Issuer, l.Subject }).IsUnique();
        modelBuilder.Entity<AdminLink>().HasIndex(l => l.AdminId);
        modelBuilder.Entity<RevokedIdentity>().HasIndex(r => new { r.Provider, r.Issuer, r.Subject }).IsUnique();
        modelBuilder.Entity<LogbookOutboxEntry>().HasIndex(e => e.EventId).IsUnique();
    }

    private sealed class UtcTicksConverter() : Microsoft.EntityFrameworkCore.Storage.ValueConversion.ValueConverter<DateTimeOffset, long>(
        v => v.UtcTicks,
        ticks => new DateTimeOffset(ticks, TimeSpan.Zero));
}

/// <summary>
/// A person who can sign in to Rigging: a local (break-glass) admin with a password, or an external admin linked to a
/// sign-in provider by <see cref="AdminLink"/> rows (docs/design-signin.md §3). An admin with any link is external,
/// whatever <see cref="Origin"/> says.
/// </summary>
public sealed class Admin
{
    public int Id { get; set; }
    public required string UserName { get; set; }
    /// <summary>The name shown in the UI, from the sign-in provider or chosen by the admin.</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(128)]
    public string? DisplayName { get; set; }
    /// <summary>Set once the admin picks their own display name, which providers then leave alone.</summary>
    public bool DisplayNameChosen { get; set; }
    [System.ComponentModel.DataAnnotations.MaxLength(254)]
    public string? Email { get; set; }
    /// <summary>The profile picture's file name in <c>&lt;data&gt;/avatars</c>, or null.</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(64)]
    public string? Picture { get; set; }
    /// <summary>A password hash (never the password), in the format the auth code chooses. Null for external admins.</summary>
    public string? PasswordHash { get; set; }
    /// <summary>How the account came to be: <c>local</c>, <c>oidc:&lt;provider&gt;</c> or <c>ldap</c>. Display and audit only.</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(64)]
    public string Origin { get; set; } = AdminOrigins.Local;
    /// <summary><c>active</c>, or <c>pending</c> until an existing admin approves a new external account.</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(16)]
    public string Status { get; set; } = AdminStatuses.Active;
    /// <summary>
    /// For an external admin, when its authorization at the provider must be checked again. Null means not authorized
    /// (never "no deadline"). Unused for local admins.
    /// </summary>
    public DateTimeOffset? AuthorizedUntil { get; set; }
    /// <summary>When access was last taken away (end-access, back-channel logout, SSO off); older attempts can't undo it.</summary>
    public DateTimeOffset? DeauthorizedAt { get; set; }
    /// <summary>When the one outage extension was used; cleared by a successful renewal or sign-in.</summary>
    public DateTimeOffset? GraceUsedAt { get; set; }
    /// <summary>Base64url SHA-256 of the one-time enrollment code a first authenticator setup needs, or null.</summary>
    public string? EnrollmentCodeHash { get; set; }
    public DateTimeOffset? EnrollmentCodeExpiresAt { get; set; }
    /// <summary>The TOTP secret, encrypted with Data Protection. Null until two-factor is set up.</summary>
    public string? TotpSecretProtected { get; set; }
    /// <summary>Base64url SHA-256 hashes of the unused recovery codes, space separated, or null.</summary>
    public string? RecoveryCodes { get; set; }
    /// <summary>The last TOTP time step accepted, so a code can't be used twice.</summary>
    public long? LastTotpStep { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? LastSignInAt { get; set; }
    public bool Disabled { get; set; }
    /// <summary>
    /// A random value replaced on every credential change: password, two-factor (set up or reset), enable and disable. A
    /// sign-in in progress is bound to it, so any such change voids it.
    /// </summary>
    public string CredentialStamp { get; set; } = "";
}

/// <summary>
/// A server-side sign-in session. The cookie carries a random token; only its SHA-256 is stored here, so a copy of the
/// database can't be used to sign in. Sign-out, password changes and "sign out everywhere" set <see cref="RevokedAt"/>.
/// </summary>
public sealed class AdminSession
{
    /// <summary>Base64url SHA-256 of the session token.</summary>
    public required string Id { get; set; }
    public int AdminId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    /// <summary>For a "remember me" sign-in, how many days it lasts (idle and at most); null for the usual 12 hours and 7 days.</summary>
    public int? RememberDays { get; set; }
    public string? UserAgent { get; set; }
    public string? Address { get; set; }
    /// <summary>How the session was signed in: <c>password</c>, <c>oidc:&lt;provider&gt;</c> or <c>ldap</c>.</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(64)]
    public string Method { get; set; } = SessionMethods.Password;
    /// <summary>Who proved the second factor: <c>totp</c> (Rigging) or <c>provider</c>.</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(16)]
    public string SecondFactor { get; set; } = SecondFactors.Totp;
    /// <summary>The provider's issuer and session id (<c>sid</c>), for back-channel logout.</summary>
    public string? ProviderIssuer { get; set; }
    public string? ProviderSid { get; set; }
    /// <summary>The provider's last ID token, encrypted with Data Protection, only as the logout and renewal hint.</summary>
    public string? IdTokenProtected { get; set; }
    /// <summary>When the provider last confirmed this session's authorization.</summary>
    public DateTimeOffset? CheckedAt { get; set; }

    /// <summary>When this session last confirmed it's the admin (<see cref="Auth.StepUp"/>); null when it hasn't.</summary>
    public DateTimeOffset? ConfirmedAt { get; set; }
}

/// <summary>
/// Links an admin to one identity at a sign-in provider: (provider, issuer, subject), for example Entra's tenant issuer and
/// object id, SHIP's issuer and objectGUID, or <c>ldap</c> and the objectGUID. An admin has links to one provider at most.
/// </summary>
public sealed class AdminLink
{
    public int Id { get; set; }
    public int AdminId { get; set; }
    /// <summary>The provider's id in configuration (<c>entra</c>, <c>ship</c>, <c>ldap</c>).</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(32)]
    public required string Provider { get; set; }
    /// <summary>The token's <c>iss</c>, or <c>ldap</c> for LDAP. Never null, so the unique index holds.</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(256)]
    public required string Issuer { get; set; }
    [System.ComponentModel.DataAnnotations.MaxLength(256)]
    public required string Subject { get; set; }
    /// <summary><c>cli</c> (made by <c>admin link</c>) or <c>jit</c> (made at a first sign-in).</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(8)]
    public required string Grant { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? LastUsedAt { get; set; }
}

/// <summary>
/// An identity whose access was taken away even if no admin or link exists for it (yet): a back-channel <c>logout</c>
/// stops sign-ins that started before it; <c>deprovisioned</c> (the last link removed) stops new accounts for it until
/// an admin links it again.
/// </summary>
public sealed class RevokedIdentity
{
    public int Id { get; set; }
    [System.ComponentModel.DataAnnotations.MaxLength(32)]
    public required string Provider { get; set; }
    [System.ComponentModel.DataAnnotations.MaxLength(256)]
    public required string Issuer { get; set; }
    [System.ComponentModel.DataAnnotations.MaxLength(256)]
    public required string Subject { get; set; }
    public DateTimeOffset RevokedAt { get; set; }
    /// <summary><c>logout</c> or <c>deprovisioned</c>.</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(16)]
    public required string Kind { get; set; }
}

/// <summary>A paired host, identified by its agent's pinned public key (design §4.1).</summary>
public sealed class AgentHost
{
    /// <summary>A random id the control plane gives the host at pairing.</summary>
    public required string Id { get; set; }
    public required string Name { get; set; }
    /// <summary>The agent's public signing key (SubjectPublicKeyInfo, base64), pinned at pairing.</summary>
    public required string AgentSigningKey { get; set; }
    /// <summary>The agent's public sealing key, for secrets delivered to it later. Null until it has one.</summary>
    public string? AgentSealingKey { get; set; }
    /// <summary>The words both sides showed at pairing.</summary>
    public required string Fingerprint { get; set; }
    public DateTimeOffset PairedAt { get; set; }
    public DateTimeOffset? LastSeenAt { get; set; }
    public string? AgentVersion { get; set; }
    public bool Removed { get; set; }
}

/// <summary>
/// A one-time pairing code (design §4.1): 10 minutes, single use. The code is a public id and a secret; only the id
/// and a hash of the secret are stored.
/// </summary>
public sealed class PairingCode
{
    public int Id { get; set; }
    /// <summary>The code's public id (4 characters), unique among unused codes; cleared a day after an unused code expires.</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(8)]
    public string? PublicId { get; set; }
    /// <summary>Base64url SHA-256 of the code's secret. Not unique: codes are found by <see cref="PublicId"/>.</summary>
    public required string CodeHash { get; set; }
    /// <summary>The name the admin chose for the host.</summary>
    public required string HostName { get; set; }
    /// <summary>Set when the code re-pairs an existing host, whose key it then replaces; null for a new host.</summary>
    public string? HostId { get; set; }
    public int CreatedByAdminId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? UsedAt { get; set; }
    /// <summary>Failed attempts against this code; it's burned after a few.</summary>
    public int FailedAttempts { get; set; }
}

/// <summary>The latest inventory a host reported, as the redacted JSON of a <c>Rigging.Contracts.InventorySnapshot</c>.</summary>
public sealed class InventoryRecord
{
    [System.ComponentModel.DataAnnotations.Key]
    public required string HostId { get; set; }
    public DateTimeOffset TakenAt { get; set; }
    public required string SnapshotJson { get; set; }
    public string? HostFactsJson { get; set; }
}

/// <summary>
/// A setting by key. Secret values (the HomePort API token) go in <see cref="ProtectedValue"/>, encrypted with Data
/// Protection, and are never returned by any API.
/// </summary>
public sealed class Setting
{
    [System.ComponentModel.DataAnnotations.Key]
    public required string Key { get; set; }
    public string? Value { get; set; }
    public string? ProtectedValue { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
}

/// <summary>Who did what. Details never contain secret values.</summary>
public sealed class AuditEntry
{
    public long Id { get; set; }
    public DateTimeOffset At { get; set; }
    /// <summary>"admin alex", "agent nas (host id)", "system".</summary>
    public required string Actor { get; set; }
    /// <summary>A stable action name, for example "host.paired", "admin.signin", "pairing.refused".</summary>
    public required string Action { get; set; }
    public string? Details { get; set; }
    public string? Address { get; set; }
}

/// <summary>Why a queued Logbook event isn't in the normal queue (docs/design-events.md §3).</summary>
public enum LogbookHold
{
    None,

    /// <summary>HomePort said its time is ahead (<c>409 time-ahead</c>): it waits for a probe.</summary>
    TimeAhead,

    /// <summary>HomePort's reserve for critical events is full (<c>503 critical-store-full</c>).</summary>
    CriticalStoreFull,
}

/// <summary>
/// One event waiting for HomePort's Logbook: the exact body bytes, which every retry sends again, and the signature over
/// them (a new key changes only the signature). Events never hold secrets.
/// </summary>
public sealed class LogbookOutboxEntry
{
    public long Id { get; set; }
    [System.ComponentModel.DataAnnotations.MaxLength(32)]
    public required string EventId { get; set; }
    [System.ComponentModel.DataAnnotations.MaxLength(128)]
    public required string Type { get; set; }
    [System.ComponentModel.DataAnnotations.MaxLength(8)]
    public required string Severity { get; set; }
    /// <summary><c>integration</c> or <c>tier0</c>, and then it's never dropped, evicted or aged out.</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(16)]
    public string? Critical { get; set; }
    /// <summary>The event's own <c>time</c>.</summary>
    public DateTimeOffset Time { get; set; }
    /// <summary>When it was queued, in seconds on the outbox's own clock, which a wall-clock jump doesn't move.</summary>
    public long EnqueuedAt { get; set; }
    public required byte[] Body { get; set; }
    [System.ComponentModel.DataAnnotations.MaxLength(22)]
    public string? KeyId { get; set; }
    /// <summary>The <c>Logbook-Signature</c> header's value; null until it's first signed.</summary>
    [System.ComponentModel.DataAnnotations.MaxLength(160)]
    public string? Signature { get; set; }
    public LogbookHold Hold { get; set; }
    /// <summary>Back in the queue after a probe was accepted; one <c>time-ahead</c> sets it and the later ones aside again.</summary>
    public bool Released { get; set; }
}
