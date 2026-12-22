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
    }

    private sealed class UtcTicksConverter() : Microsoft.EntityFrameworkCore.Storage.ValueConversion.ValueConverter<DateTimeOffset, long>(
        v => v.UtcTicks,
        ticks => new DateTimeOffset(ticks, TimeSpan.Zero));
}

/// <summary>A person who can sign in to Rigging. v0 has local admins only (design §10).</summary>
public sealed class Admin
{
    public int Id { get; set; }
    public required string UserName { get; set; }
    /// <summary>A password hash (never the password), in the format the auth code chooses.</summary>
    public required string PasswordHash { get; set; }
    /// <summary>The TOTP secret, encrypted with Data Protection. Null until two-factor is set up.</summary>
    public string? TotpSecretProtected { get; set; }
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
    public string? UserAgent { get; set; }
    public string? Address { get; set; }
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
    /// <summary>"admin josh", "agent nas (host id)", "system".</summary>
    public required string Actor { get; set; }
    /// <summary>A stable action name, for example "host.paired", "admin.signin", "pairing.refused".</summary>
    public required string Action { get; set; }
    public string? Details { get; set; }
    public string? Address { get; set; }
}
