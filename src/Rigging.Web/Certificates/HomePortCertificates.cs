using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Audit;
using Rigging.Web.Connections;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.HomePort;
using Rigging.Web.Status;
using static Rigging.Web.Certificates.HomePortCertificateCodes;

namespace Rigging.Web.Certificates;

/// <summary>How a certificate, or HomePort's certificate API, stands, in the suite's status words.</summary>
public enum CertHealth
{
    /// <summary>OK.</summary>
    Ok,

    /// <summary>Amber: Rigging is on it, or tries again by itself ("Renewing", "Waiting").</summary>
    Working,

    /// <summary>Needs setup: something has to be set up first, and the message says what.</summary>
    NeedsSetup,

    /// <summary>Problem.</summary>
    Problem,
}

/// <summary>One certificate HomePort lists, with what Rigging makes of it.</summary>
/// <param name="Names">Its names, or for one that never had a certificate the names its request asked for.</param>
/// <param name="RenewAt">When Rigging renews it by itself (about two thirds of its life).</param>
public sealed record CertificateRow(
    HomePortCertificate Certificate, IReadOnlyList<string> Names, CertHealth Health, string Label, string Message,
    DateTimeOffset? RenewAt, bool CanRenew);

/// <summary>A HomePort's certificates. <see cref="Health"/> and <see cref="Message"/> are about its certificate API.</summary>
public sealed record CertificatesView(
    string PortalId, string PortalName, CertHealth Health, string Message, IReadOnlyList<CertificateRow> Rows, DateTimeOffset At);

/// <summary>What one renewal came to.</summary>
public sealed record CertResult(CertHealth Health, string Message);

/// <summary>
/// The HomePort certificate adapter (contract C26, HomePort docs/admin-api.md "Certificates"). HomePort makes the key
/// and never gives it out: Rigging asks for a signing request, has the agent that manages the names' DNS get it signed
/// through ACME DNS-01 (<c>cert.issue</c>), and sends back the chain. Every step is audited; a failure is audited as
/// <see cref="FailedAction"/>, which the alert watcher sends. Runs one renewal at a time.
/// </summary>
public sealed class HomePortCertificates(IServiceScopeFactory scopes, TimeProvider time) : IDisposable
{
    internal TimeProvider Time => time;

    public void Dispose() => _running.Dispose();

    public const string StateKey = "certificates.homeport";
    public const string FailedAction = "certificates.failed";
    public const string RenewedAction = "certificates.renewed";

    /// <summary>A test order in test mode, whether it passed or not. Not an alert: someone is watching it.</summary>
    public const string TestAction = "certificates.test";

    /// <summary>The setting for test mode: "true" while it's on.</summary>
    public const string TestModeKey = "certificates.test-mode";

    /// <summary>
    /// Test mode: "Renew now" and "Get a certificate" order from Let's Encrypt's staging service and send HomePort no
    /// certificate. The scheduled renewals and "Replace key" are always real.
    /// </summary>
    public static async Task<bool> TestModeAsync(RiggingDb db, CancellationToken ct = default) =>
        (await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == TestModeKey, ct))?.Value == "true";

    public async Task SetTestModeAsync(bool on, Actor actor, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(actor);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == TestModeKey, ct);
        if (row is null)
        {
            row = new Setting { Key = TestModeKey };
            db.Settings.Add(row);
        }

        row.Value = on ? "true" : "false";
        row.UpdatedAt = time.GetUtcNow();
        AuditLog.Add(db, actor.Name, "certificates.test-mode", on ? "Certificate test mode turned on" : "Certificate test mode turned off", actor.Address);
        await db.SaveChangesAsync(ct);
    }

    /// <summary>Let's Encrypt's limit for the exact same set of names.</summary>
    public const int WeeklyLimit = 5;

    public static readonly TimeSpan LimitWindow = TimeSpan.FromDays(7);

    /// <summary>After a failure the scheduled run waits this long; "Renew now" doesn't.</summary>
    public static readonly TimeSpan Backoff = TimeSpan.FromHours(6);

    /// <summary>A waiting request with less time than this left is replaced before it's signed.</summary>
    public static readonly TimeSpan MinRequestLeft = TimeSpan.FromHours(24);

    private readonly SemaphoreSlim _running = new(1, 1);
    private readonly Lock _lock = new();
    private readonly Dictionary<string, CertificatesView> _last = new(StringComparer.Ordinal);

    /// <summary>The id and names Rigging renews; tells the page "Renewing" while it runs.</summary>
    public string? Running { get; private set; }

    /// <summary>The last view read for each portal, for the expiry list.</summary>
    public IReadOnlyList<CertificatesView> LastViews()
    {
        lock (_lock)
        {
            return [.. _last.Values];
        }
    }

    // What HomePort's codes mean here, in the glossary's words. Every code the adapter acts on is in this table.
    internal static readonly IReadOnlyDictionary<string, (CertHealth Health, string Text)> CodeMessages =
        new Dictionary<string, (CertHealth, string)>(StringComparer.Ordinal)
        {
            [AuthRequired] = (CertHealth.NeedsSetup, "HomePort didn't receive Rigging's token. Check it under Portals."),
            [TokenRefused] = (CertHealth.NeedsSetup, "HomePort refused Rigging's token. Enter a new one under Portals."),
            [TokenRevoked] = (CertHealth.NeedsSetup, "HomePort says Rigging's token was revoked. Enter a new one under Portals."),
            [TokenExpired] = (CertHealth.NeedsSetup, "Rigging's HomePort token has expired. Enter a new one under Portals."),
            [Scope] = (CertHealth.NeedsSetup, "Rigging's token lacks certificates:write. An Admin adds it in HomePort, confirming it's them."),
            [NotYours] = (CertHealth.Problem, "That certificate isn't Rigging's in HomePort, so Rigging leaves it alone."),
            [NotFound] = (CertHealth.Problem, "HomePort has no certificate with that id."),
            [NoPrevious] = (CertHealth.Ok, "There was no previous certificate left to delete."),
            [RequestNotFound] = (CertHealth.Problem, "HomePort no longer has that signing request: it expired or was replaced, or its key is gone after a restore. Renew now starts a new one."),
            [RequestPending] = (CertHealth.Problem, "A request with other names is waiting for this id in HomePort."),
            [RequestUsed] = (CertHealth.Problem, "HomePort already closed that request with another certificate. Renew now starts a new one."),
            [TooManyRequests] = (CertHealth.Problem, "This token already has 10 pending requests in HomePort. One frees up when it completes or expires after 7 days."),
            [TooMany] = (CertHealth.Problem, "HomePort keeps at most 100 certificates, and this would be one more. Delete one in HomePort first."),
            [LastOne] = (CertHealth.Problem, "HomePort keeps the last valid certificate for its own address while its HTTPS is on."),
            [InvalidId] = (CertHealth.Problem, "HomePort doesn't take that id. Use lower-case letters, digits and dashes, up to 63."),
            [InvalidNames] = (CertHealth.Problem, "HomePort doesn't take those names: 1 to 100 DNS names, with * only as the whole first label."),
            [NameNotAllowed] = (CertHealth.Problem, "A name is outside HomePort's own domains (its app domain, cookie domain or public address)."),
            [InvalidChain] = (CertHealth.Problem, "HomePort couldn't read the chain, or it's out of order."),
            [KeyMismatch] = (CertHealth.Problem, "HomePort says the certificate wasn't made from its signing request."),
            [NamesMismatch] = (CertHealth.Problem, "HomePort says the certificate's names aren't exactly the request's."),
            [NotValidNow] = (CertHealth.Problem, "HomePort says the certificate isn't valid now. Check this computer's clock."),
            [NotTrusted] = (CertHealth.Problem, "HomePort doesn't trust the certificate's authority. It takes public certificates only, not ones from a private authority."),
            [InProgress] = (CertHealth.Working, "HomePort is still working on the last request. Rigging tries again later."),
            [AnswerLost] = (CertHealth.Working, "HomePort made the change but lost its answer, so Rigging reads it again."),
            [KeyReused] = (CertHealth.Problem, "HomePort saw the same request key with a different request. Renew now sends a fresh one."),
            [PreconditionFailed] = (CertHealth.Working, "The certificate changed in HomePort meanwhile, so Rigging read it again."),
            [PreconditionRequired] = (CertHealth.Problem, "HomePort wanted an ETag that Rigging didn't send. That's a bug in Rigging."),
            [TooLarge] = (CertHealth.Problem, "The chain is over HomePort's 64 KiB limit."),
            [RateLimited] = (CertHealth.Working, "HomePort's rate limit was reached. Rigging tries again later."),
        };

    internal static (CertHealth Health, string Text) Describe(HomePortAnswer answer)
    {
        if (answer.Status is null)
        {
            return (CertHealth.Working, $"{answer.Problem ?? "HomePort didn't answer."} Rigging tries again later.");
        }

        // HomePort's own words name the address and say what to do.
        if (answer is { Code: LastOne, Detail: { } detail })
        {
            return (CertHealth.Problem, detail);
        }

        if (answer.Code is { } code && CodeMessages.TryGetValue(code, out var known))
        {
            return known;
        }

        return answer.StatusCode switch
        {
            401 => (CertHealth.NeedsSetup, "HomePort didn't accept Rigging's token (HTTP 401). Check it under Portals."),
            403 => (CertHealth.NeedsSetup, "Rigging's token isn't allowed to do this (HTTP 403). It needs certificates:write."),
            >= 500 => (CertHealth.Working, $"Something failed in HomePort (HTTP {answer.StatusCode}). Rigging tries again later."),
            _ => (CertHealth.Problem, answer.Code is { } other
                ? $"HomePort answered HTTP {answer.StatusCode} ({other})."
                : answer.Problem ?? $"HomePort answered HTTP {answer.StatusCode}."),
        };
    }

    /// <summary>Reads what HomePort offers and lists, without changing anything.</summary>
    public async Task<CertificatesView> ReadAsync(string portalId, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var db = services.GetRequiredService<RiggingDb>();
        var portal = await Portals.GetAsync(db, services.GetRequiredService<IDataProtectionProvider>(), portalId, ct);
        var view = await ReadAsync(services, db, portal, portalId, ct);
        Remember(view);
        return view;
    }

    private async Task<CertificatesView> ReadAsync(IServiceProvider services, RiggingDb db, Portal? portal, string portalId, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        if (portal is not { Url: { } url, Token: { } token })
        {
            return new(portalId, portal?.Name ?? "HomePort", CertHealth.NeedsSetup, "Connect HomePort with its address and Rigging's token first.", [], now);
        }

        var client = services.GetRequiredService<HomePortClient>();
        var (offered, health, message) = await CapabilitiesAsync(client, url, token, ct);
        if (!offered)
        {
            return new(portal.Id, portal.Name, health, message, [], now);
        }

        var list = await client.SendAsync(url, token, HttpMethod.Get, HomePortClient.CertificatesPath, null, ct);
        if (!list.Ok)
        {
            var (h, text) = list.Code == Scope
                ? (CertHealth.NeedsSetup, "Rigging's token can't read certificates: it needs certificates:read or certificates:write.")
                : Describe(list);
            return new(portal.Id, portal.Name, h, text, [], now);
        }

        var certificates = HomePortCertificateJson.Read<HomePortCertificateList>(list.Root)?.Certificates ?? [];
        var state = await LoadAsync(db, ct);
        var rows = certificates.Where(c => c.Id.Length > 0)
            .Select(c => Row(c, state.Entries.GetValueOrDefault(EntryKey(portal.Id, c.Id)), now))
            .OrderBy(r => r.Certificate.IsRiggings ? 0 : 1).ThenBy(r => r.Certificate.Id, StringComparer.Ordinal)
            .ToList();
        return new(portal.Id, portal.Name, CertHealth.Ok, "", rows, now);
    }

    /// <summary>
    /// <c>GET /gate/capabilities</c>: the API is there only when <c>families.certificates.features</c> has
    /// <c>requests</c> and its <c>kinds</c> has <c>public</c>. A 404 or a missing family means no certificate API. A
    /// missing gate, tabs or other family isn't an error.
    /// </summary>
    internal static async Task<(bool Offered, CertHealth Health, string Message)> CapabilitiesAsync(
        HomePortClient client, Uri url, string token, CancellationToken ct)
    {
        var answer = await client.SendAsync(url, token, HttpMethod.Get, HomePortClient.CapabilitiesPath, null, ct);
        if (answer.Status == HttpStatusCode.NotFound)
        {
            return (false, CertHealth.NeedsSetup, "This HomePort has no certificate API yet. Update HomePort to a version with it.");
        }

        if (!answer.Ok)
        {
            return answer.Code == Scope
                ? (false, CertHealth.NeedsSetup, "Rigging's token can't read what HomePort offers: give it certificates:write (or gate:read).")
                : Describe(answer) is var (h, text) ? (false, h, text) : default;
        }

        if (answer.Root is not { } root || !root.TryGetProperty("families", out var families) || families.ValueKind != JsonValueKind.Object
            || !families.TryGetProperty("certificates", out var certificates) || certificates.ValueKind != JsonValueKind.Object)
        {
            return (false, CertHealth.NeedsSetup, "This HomePort can't keep certificates: it's an older version, or it can't write to its key folder.");
        }

        if (!Has(certificates, "features", "requests"))
        {
            return (false, CertHealth.NeedsSetup, "This HomePort doesn't take signing requests through its API.");
        }

        return Has(certificates, "kinds", "public")
            ? (true, CertHealth.Ok, "")
            : (false, CertHealth.NeedsSetup, "This HomePort doesn't take public certificates through its API.");

        static bool Has(JsonElement family, string list, string value) =>
            family.TryGetProperty(list, out var items) && items.ValueKind == JsonValueKind.Array
            && items.EnumerateArray().Any(i => i.ValueKind == JsonValueKind.String && i.GetString() == value);
    }

    /// <summary>The names to renew: the certificate's, or for one that never had one, its request's, or the last Rigging asked for.</summary>
    internal static IReadOnlyList<string> NamesOf(HomePortCertificate certificate, CertEntry? entry) =>
        certificate.Names is { Count: > 0 } names ? names
        : certificate.Pending?.Names is { Count: > 0 } asked ? asked
        : entry?.Names ?? entry?.TestNames ?? [];

    private CertificateRow Row(HomePortCertificate c, CertEntry? entry, DateTimeOffset now)
    {
        var names = NamesOf(c, entry);
        DateTimeOffset? renewAt = c is { NotBefore: { } from, NotAfter: { } to } ? from + ((to - from) * 2 / 3) : null;
        if (!c.IsRiggings)
        {
            var (h, l) = c.State switch
            {
                StateOk => (CertHealth.Ok, "OK"),
                StateExpired => (CertHealth.Problem, "Expired"),
                _ => (CertHealth.Problem, "Problem"),
            };
            return new(c, names, h, l, $"Not Rigging's ({c.Owner ?? "no owner"}): HomePort or an Admin looks after it.", null, false);
        }

        var running = Running == EntryKey("", c.Id);
        if (running)
        {
            return new(c, names, CertHealth.Working, "Renewing", "Rigging is getting a new certificate.", renewAt, false);
        }

        // Held back by HomePort: a problem until a certificate goes in, whatever a later try ran into.
        if (entry?.Hold is { } held)
        {
            var shown = entry.Message is not { } last ? held.Words
                : last.Contains(held.Words, StringComparison.Ordinal) ? last
                : $"{held.Words} Last try: {last}";
            return new(c, names, CertHealth.Problem, "Problem", shown, renewAt, names.Count > 0);
        }

        if (entry is { Health: CertHealth.Problem or CertHealth.NeedsSetup } failed && failed.At >= (c.NotBefore ?? DateTimeOffset.MinValue))
        {
            return new(c, names, failed.Health, failed.Health == CertHealth.Problem ? "Problem" : "Needs setup", failed.Message ?? "", renewAt, names.Count > 0);
        }

        var notInUse = c.InUse ? "" : " Not in use: HomePort's own HTTPS is off, or no address uses this certificate.";
        var (health, label, message) = c.State switch
        {
            StateNeedsCertificate => (CertHealth.Working, "Waiting", "HomePort lost the key (after a restore, say). Rigging gets a new certificate by itself."),
            StateExpired => (CertHealth.Problem, "Expired", "The certificate has expired. Renew now gets a new one."),
            StateRefused => (CertHealth.Problem, "Problem", c.LastRefusal?.Code is { } code && CodeMessages.TryGetValue(code, out var known)
                ? known.Text : "HomePort refused the last chain sent for it."),
            StatePending when c.Pending is null => (CertHealth.Working, "Waiting", "HomePort lost the request's key. Rigging starts a new one by itself."),
            StatePending => (CertHealth.Working, "Waiting", "A signing request is waiting for its certificate."),
            StateOk => (CertHealth.Ok, "OK", (renewAt is { } at ? $"Renews by itself around {at.UtcDateTime.ToString("d MMM yyyy", CultureInfo.InvariantCulture)}." : "") + notInUse),
            _ => (CertHealth.Problem, "Problem", $"HomePort reports a state Rigging doesn't know ({c.State})."),
        };
        if (entry is { Health: CertHealth.Working, Message: { Length: > 0 } waiting } && c.State != StateOk)
        {
            message = waiting;
        }

        if (entry?.TestOnly == true && c.Fingerprint is null)
        {
            message = "Only tested so far. With test mode off, Renew now gets the real certificate.";
        }

        return new(c, names, health, label, message.Trim(), renewAt, names.Count > 0);
    }

    /// <summary>
    /// Whether the scheduled run renews it now: HomePort lost the key, it expired, a request lost its key or is waiting,
    /// a chain Rigging got wasn't delivered yet, or two thirds of its life has gone. Never before the backoff after a
    /// failure, and a chain HomePort is holding back waits until it's <see cref="Released"/>.
    /// </summary>
    /// <param name="all">Every certificate that HomePort lists.</param>
    internal static bool IsDue(HomePortCertificate c, CertEntry? entry, IReadOnlyList<HomePortCertificate> all, DateTimeOffset now)
    {
        // A new id that was only tested waits for someone to ask for the real one.
        if (!c.IsRiggings || NamesOf(c, entry).Count == 0 || entry?.NextTry > now || (entry?.TestOnly == true && c.Fingerprint is null))
        {
            return false;
        }

        // Nothing is ordered or sent while HomePort would only refuse it again. A name Rigging only guessed is enough to
        // send the chain it already has, not to order another.
        if (entry?.Hold is { } hold)
        {
            return NothingToPushOut(c) || Takes(hold, entry.Delivery?.Names ?? entry.Names)
                || (Covered(hold, c, all, now) && (hold.Told || entry.Delivery is not null));
        }

        if (entry?.Delivery is not null || entry?.DeletePrevious is not null)
        {
            return true;
        }

        return c.State switch
        {
            StateNeedsCertificate or StateExpired or StatePending or StateRefused => true,
            _ => c is { NotBefore: { } from, NotAfter: { } to } && now >= from + ((to - from) * 2 / 3),
        };
    }

    /// <summary>Whether HomePort has no <c>previous</c> it could lose here (it's gone, or HomePort lost the current key).</summary>
    private static bool NothingToPushOut(HomePortCertificate held) => held.Previous is null || held.State == StateNeedsCertificate;

    // Whether a chain for these names would be taken: it covers the name HomePort is guarding.
    private static bool Takes(Hold hold, IReadOnlyList<string>? names) => hold.Name is { } name && Covers(names, name);

    /// <summary>
    /// Whether a certificate for the name HomePort guards has appeared, under any id, that wasn't there when it refused.
    /// Never when Rigging doesn't know the name.
    /// </summary>
    private static bool Covered(Hold hold, HomePortCertificate held, IReadOnlyList<HomePortCertificate> all, DateTimeOffset now) =>
        hold.Name is { } name && ValidFor(name, held.Id, all, now).Any(f => !hold.Seen.Contains(f));

    // The fingerprints of the valid certificates for the name. The held id's own previous is the one that would be pushed
    // out, so it doesn't count.
    private static IEnumerable<string> ValidFor(string name, string heldId, IReadOnlyList<HomePortCertificate> all, DateTimeOffset now)
    {
        foreach (var c in all)
        {
            if (c is { State: StateOk, Fingerprint: { } current } && c.NotAfter > now && Covers(c.Names, name))
            {
                yield return current;
            }

            if (c.Id != heldId && c.Previous is { Fingerprint: { } previous } kept && kept.NotAfter > now && Covers(kept.Names, name))
            {
                yield return previous;
            }
        }
    }

    // By its DNS names, exactly or by a wildcard for one label: a common name never counts.
    private static bool Covers(IReadOnlyList<string>? names, string name) => names?.Any(n => StatusColumns.NameCovers(n, name)) == true;

    /// <summary>
    /// HomePort's public name when its answer doesn't say: the address Rigging reaches it at, if the certificate it keeps
    /// covers that and the new one doesn't. Null otherwise, as Rigging can't know. Never read from HomePort's sentence.
    /// </summary>
    internal static string? GuessName(IReadOnlyList<string>? kept, IReadOnlyList<string> sent, Uri homePort)
    {
        var host = SigningRequests.Normalize(homePort.IdnHost);
        return Covers(kept, host) && !Covers(sent, host) ? host : null;
    }

    /// <summary>Renews every Rigging-owned certificate that's due, on every portal. The scheduled run.</summary>
    public async Task RunDueAsync(CancellationToken ct)
    {
        IReadOnlyList<Portal> portals;
        await using (var scope = scopes.CreateAsyncScope())
        {
            portals = await Portals.ListAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(),
                scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>(), ct);
        }

        foreach (var portal in portals.Where(p => p.TokenSet))
        {
            var view = await ReadAsync(portal.Id, ct);
            CertState state;
            await using (var scope = scopes.CreateAsyncScope())
            {
                state = await LoadAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), ct);
            }

            List<HomePortCertificate> all = [.. view.Rows.Select(r => r.Certificate)];
            foreach (var row in view.Rows)
            {
                if (IsDue(row.Certificate, state.Entries.GetValueOrDefault(EntryKey(portal.Id, row.Certificate.Id)), all, time.GetUtcNow()))
                {
                    await RenewAsync(portal.Id, row.Certificate.Id, null, false, new Actor(AuditLog.System), ct, scheduled: true);
                }
            }
        }
    }

    /// <summary>
    /// Gets <paramref name="id"/> a new certificate now ("Renew now"), with <paramref name="names"/> for a new id (null
    /// keeps the current names). <paramref name="newKey"/> is for a compromised key: HomePort makes a new one, and once
    /// the new certificate is in, Rigging destroys the previous one's key.
    /// </summary>
    public async Task<CertResult> RenewAsync(
        string portalId, string id, IReadOnlyList<string>? names, bool newKey, Actor actor, CancellationToken ct, bool scheduled = false)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(actor);
        // The scheduled run waits its turn; a click is told to try again.
        if (scheduled)
        {
            await _running.WaitAsync(ct);
        }
        else if (!await _running.WaitAsync(0, ct))
        {
            return new(CertHealth.Working, "Rigging is already renewing a certificate. Try again when it's done.");
        }

        try
        {
            Running = EntryKey("", id);
            await using var scope = scopes.CreateAsyncScope();
            var run = new Run(this, scope.ServiceProvider, portalId, id, actor, scheduled, ct);
            var result = await run.ExecuteAsync(names, newKey);
            return result;
        }
        finally
        {
            Running = null;
            _running.Release();
        }
    }

    private void Remember(CertificatesView view)
    {
        lock (_lock)
        {
            _last[view.PortalId] = view;
        }
    }

    internal static string EntryKey(string portalId, string id) => $"{portalId}/{id}";

    internal static string NameSet(IEnumerable<string> names) =>
        string.Join(",", names.Select(SigningRequests.Normalize).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));

    internal static async Task<CertState> LoadAsync(RiggingDb db, CancellationToken ct)
    {
        var row = await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == StateKey, ct);
        if (row?.Value is not { Length: > 0 } json)
        {
            return new();
        }

        try
        {
            return JsonSerializer.Deserialize<CertState>(json, RiggingJson.Options) ?? new();
        }
        catch (JsonException)
        {
            return new();
        }
    }

    internal static async Task SaveAsync(RiggingDb db, CertState state, DateTimeOffset now, CancellationToken ct)
    {
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == StateKey, ct);
        if (row is null)
        {
            row = new Setting { Key = StateKey };
            db.Settings.Add(row);
        }

        row.Value = JsonSerializer.Serialize(state, RiggingJson.Options);
        row.UpdatedAt = now;
        await db.SaveChangesAsync(ct);
    }

    /// <summary>One renewal, step by step. Each step is audited; the state is saved before anything that can't be taken back.</summary>
    private sealed class Run(
        HomePortCertificates owner, IServiceProvider services, string portalId, string id, Actor actor, bool scheduled, CancellationToken ct)
    {
        private readonly RiggingDb _db = services.GetRequiredService<RiggingDb>();
        private readonly HomePortClient _client = services.GetRequiredService<HomePortClient>();
        private readonly DateTimeOffset _started = owner.Time.GetUtcNow();
        private CertState _state = new();
        private CertEntry _entry = new();
        private string _label = "";
        private Uri _url = null!;
        private string _token = "";

        // This run replaced the compromised certificate itself, so the PUT's ETag is the one to delete it with.
        private bool _replacesCompromised;

        // The names this entry asked for before this run, to tell Rigging's own waiting request from another's.
        private IReadOnlyList<string>? _askedBefore;

        // A test run: it counts, alerts, holds back and saves nothing that a real renewal reads.
        private bool _test;

        public async Task<CertResult> ExecuteAsync(IReadOnlyList<string>? asked, bool newKey)
        {
            var portal = await Portals.GetAsync(_db, services.GetRequiredService<IDataProtectionProvider>(), portalId, ct);
            if (portal is not { Url: { } url, Token: { } token })
            {
                return new(CertHealth.NeedsSetup, "Connect HomePort with its address and Rigging's token first.");
            }

            (_url, _token) = (url, token);
            _state = await LoadAsync(_db, ct);
            _entry = _state.Entries.GetValueOrDefault(EntryKey(portalId, id)) ?? new CertEntry();
            _label = $"{portal.Name} certificate {id}";

            // The scheduled run and Replace key are always real. A test never touches what a real renewal has waiting.
            _test = !scheduled && !newKey && await TestModeAsync(_db, ct);
            if (_test && (_entry.Delivery is not null || _entry.Hold is not null || _entry.DeletePrevious is not null))
            {
                return new(CertHealth.Problem, "A real change to this certificate is still waiting to finish, so nothing was tested. Turn test mode off and press Renew now.");
            }

            var (offered, health, message) = await CapabilitiesAsync(_client, url, token, ct);
            if (!offered)
            {
                return await FailAsync(health, message);
            }

            // The current state, for the names, the fingerprint a new key replaces, and that it's Rigging's.
            var current = await GetAsync();
            if (current.Certificate is { IsRiggings: false } theirs)
            {
                return await FailAsync(CertHealth.Problem, $"That certificate isn't Rigging's in HomePort ({theirs.Owner ?? "no owner"}), so Rigging leaves it alone.");
            }

            if (current.Answer is { Ok: false } read && read.Code != NotFound)
            {
                var (h, text) = Describe(read);
                return await FailAsync(h, text);
            }

            // A chain HomePort is holding back goes again with the names it was made for.
            var hold = _test ? null : _entry.Hold;
            var heldNames = hold is null ? null : _entry.Delivery?.Names ?? _entry.Names;
            var names = (asked is { Count: > 0 } ? asked : heldNames ?? (current.Certificate is { } c ? NamesOf(c, _entry) : _entry.Names ?? []))
                .Select(SigningRequests.Normalize).Distinct(StringComparer.Ordinal).ToList();
            if (names.Count == 0)
            {
                return await FailAsync(CertHealth.NeedsSetup, "Rigging doesn't know which names this certificate is for. Enter them and try again.");
            }

            // A new key never shrinks a certificate's names (C26, Let's Encrypt limits).
            if (newKey && current.Certificate?.Names is { Count: > 0 } today && !today.All(n => names.Contains(SigningRequests.Normalize(n))))
            {
                return await FailAsync(CertHealth.Problem, "A new key must keep every name the certificate covers today.");
            }

            // While it's held, a new certificate is only ordered when HomePort would take it: another for the same names
            // would be refused too, and would count against Let's Encrypt's limit.
            var mayOrder = true;
            if (hold is not null)
            {
                if (await ListAsync() is not { } all)
                {
                    return await FailAsync(CertHealth.Working, "Rigging couldn't read HomePort's certificates, so it left the held one for later.");
                }

                var stored = current.Certificate;
                var same = !newKey && heldNames is not null && SigningRequests.SameNames(heldNames, names);
                var covered = stored is not null && Covered(hold, stored, all, owner.Time.GetUtcNow());
                // Renew now also tries when Rigging can't tell by itself: HomePort didn't name what it guards, or nothing
                // is in use, so its HTTPS may be off.
                mayOrder = stored is null || NothingToPushOut(stored) || Takes(hold, names)
                    || (covered && (hold.Told || !scheduled))
                    || (!scheduled && same && (!hold.Told || !all.Any(x => x.InUse)));
                var resends = same && _entry.Delivery is not null && (!scheduled || covered);
                if (!mayOrder && !resends)
                {
                    var why = $"No new certificate was ordered. {hold.Words}";
                    await AuditAsync("certificates.waiting", $"{_label}: {why}");
                    return new(CertHealth.Problem, why);
                }
            }

            _askedBefore = _entry.Names;
            _entry = _entry with { Names = names, TestOnly = false };
            if (_test)
            {
                await SaveTestAsync(names, current.Certificate?.Fingerprint is not null);
            }

            // A Replace key that didn't finish: while the compromised certificate is still the current one, carry on
            // with a new key, and never call the delete done.
            var continuing = !newKey && _entry.DeletePrevious is { } unfinished && current.Certificate?.Fingerprint == unfinished.Fingerprint;
            if (continuing)
            {
                newKey = true;
                _replacesCompromised = true;
            }
            else if (newKey && current.Certificate?.Fingerprint is { } compromised)
            {
                _entry = _entry with { DeletePrevious = new PreviousToDelete(compromised, null) };
                _replacesCompromised = true;
            }

            // A chain Rigging got but couldn't deliver is sent again first: it's already counted, and it's still good.
            if (_entry.Delivery is { } waiting && (!newKey || continuing) && SigningRequests.SameNames(waiting.Names, names))
            {
                var resent = await DeliverAsync(waiting);
                if (resent is not null)
                {
                    return resent;
                }

                // The held request is gone (it expired, say). Still nothing to order until HomePort would take it.
                if (!mayOrder)
                {
                    return await FailAsync(CertHealth.Problem, $"HomePort no longer has the signing request it was holding. {hold!.Words}");
                }
            }
            else if (_entry.Delivery is not null)
            {
                _entry = _entry with { Delivery = null };
            }

            if (_entry.Delivery is null && _entry.DeletePrevious is not null && !newKey && !_replacesCompromised)
            {
                // Only the delete was left from last time.
                return await DeletePreviousAsync();
            }

            var nameSet = NameSet(names);
            var since = _started - LimitWindow;
            _state = _state with { Issued = [.. _state.Issued.Where(i => i.At > since)] };
            var counted = _state.Issued.Where(i => i.NameSet == nameSet).OrderBy(i => i.At).ToList();
            if (!_test && counted.Count >= WeeklyLimit)
            {
                var next = counted[0].At + LimitWindow;
                return await FailAsync(CertHealth.Problem,
                    $"Let's Encrypt allows {WeeklyLimit} certificates a week for exactly these names, and Rigging has got {counted.Count} since {Day(counted[0].At)}. It can get the next one after {Day(next)}.",
                    retryAt: next);
            }

            var request = await RequestAsync(names, newKey);
            if (request.Csr is not { } csr)
            {
                return request.Failure!;
            }

            var csrDer = SigningRequests.FromPem(csr);
            if (csrDer is null)
            {
                return await FailAsync(CertHealth.Problem, "HomePort's signing request couldn't be read, so it wasn't sent to Let's Encrypt.");
            }

            // Checked before the order is counted: Let's Encrypt would refuse it at the end.
            if (SigningRequests.DnsNames(csrDer) is not { } listed)
            {
                return await FailAsync(CertHealth.Problem, $"HomePort's signing request wasn't sent to Let's Encrypt: {SigningRequests.Problem(csrDer)}");
            }

            if (!SigningRequests.SameNames(listed, names))
            {
                return await FailAsync(CertHealth.Problem, "HomePort's signing request doesn't list exactly the names asked for, so it wasn't sent to Let's Encrypt.");
            }

            // Counted before it's sent: an order whose answer is lost may still have been issued. A test never counts.
            if (!_test)
            {
                _state = _state with { Issued = [.. _state.Issued, new IssuedSet(nameSet, owner.Time.GetUtcNow())] };
            }

            await SaveEntryAsync();
            await AuditAsync("certificates.issue",
                $"{_label} ({string.Join(", ", names)}): asked Let's Encrypt{(_test ? "'s staging service (test)" : "")} through DNS-01");

            var issued = await services.GetRequiredService<ICertificateIssuing>().IssueAsync(csrDer, names, _test, ct);
            if (!_test && !issued.Ok && !issued.MaybeIssued)
            {
                // Nothing was issued: give the count back.
                var mine = _state.Issued.LastOrDefault(i => i.NameSet == nameSet);
                _state = _state with { Issued = [.. _state.Issued.Where(i => !ReferenceEquals(i, mine))] };
            }

            if (!issued.Ok || issued.ChainPem is not { } chain)
            {
                return await FailAsync(issued.NeedsSetup ? CertHealth.NeedsSetup : CertHealth.Problem, issued.Message);
            }

            var (leaf, problem) = ChainCheck.Check(chain, csrDer, names, owner.Time.GetUtcNow());
            if (leaf is null)
            {
                return await FailAsync(CertHealth.Problem, $"The new certificate failed Rigging's own check, so it wasn't sent: {problem}");
            }

            if (_test)
            {
                const string passed = "Test passed: Let's Encrypt's staging service issued a certificate for these names, so DNS works. It wasn't sent to HomePort. Turn test mode off to get a real one.";
                await AuditAsync(TestAction, $"{_label}: {passed}");
                return new(CertHealth.Ok, passed);
            }

            var delivery = new Delivery(request.RequestId!, chain, leaf.Fingerprint, names, Guid.NewGuid().ToString("N"));
            _entry = _entry with { Delivery = delivery };
            await SaveEntryAsync();
            await AuditAsync("certificates.issued", $"{_label}: issued{(issued.Host is { } host ? $" through {host}" : "")}, fingerprint {leaf.Fingerprint[..16]}…, until {Day(leaf.NotAfter)}");
            return await DeliverAsync(delivery) ?? await FailAsync(CertHealth.Problem, "HomePort no longer takes that chain. Renew now starts a new request.");
        }

        private sealed record Requested(string? RequestId, string? Csr, CertResult? Failure);

        /// <summary><c>POST /certificates/requests</c>, with the re-sends HomePort's text asks for.</summary>
        private async Task<Requested> RequestAsync(IReadOnlyList<string> names, bool newKey)
        {
            for (var attempt = 0; attempt < 3; attempt++)
            {
                // The same request after a dropped answer keeps its key, so HomePort answers it once.
                var body = new { id, names, newKey };
                var signature = $"{NameSet(names)}|{newKey}";
                if (_entry.Post is not { } post || post.Signature != signature)
                {
                    _entry = _entry with { Post = new PostKey(Guid.NewGuid().ToString("N"), signature, owner.Time.GetUtcNow()) };
                }

                await SaveEntryAsync();
                await AuditAsync("certificates.request", $"{_label} ({string.Join(", ", names)}): asked HomePort for a signing request{(newKey ? " with a new key" : "")}");
                var answer = await _client.SendAsync(_url, _token, HttpMethod.Post, "api/admin/v1/certificates/requests", body, ct,
                    idempotencyKey: _entry.Post!.Key);
                if (answer.Ok && HomePortCertificateJson.Read<HomePortSigningRequest>(answer.Root) is { RequestId: { Length: > 0 } requestId, Csr: { Length: > 0 } csr } made)
                {
                    _entry = _entry with { Post = null };
                    if (made.Expires is { } expires && expires - owner.Time.GetUtcNow() < MinRequestLeft && !newKey)
                    {
                        // Too little time left to be sure it's signed in time: start afresh.
                        newKey = true;
                        continue;
                    }

                    return new(requestId, csr, null);
                }

                if (answer.Ok)
                {
                    return new(null, null, await FailAsync(CertHealth.Problem, "HomePort's answer to the signing request couldn't be read."));
                }

                switch (answer.Code)
                {
                    case AnswerLost:
                        // HomePort's text: send it again with newKey false and a new key to get the pending request.
                        newKey = false;
                        _entry = _entry with { Post = null };
                        continue;
                    case RequestPending when !newKey:
                        // Replace the waiting request only when it's the one this Rigging asked for last. Another
                        // Rigging with an owner-rigging token may have an order in flight for it: then wait.
                        var waitingNames = (await GetAsync()).Certificate?.Pending?.Names;
                        if (waitingNames is { Count: > 0 }
                            && new[] { _askedBefore, _entry.TestNames }.Any(mine => mine is { Count: > 0 } && SigningRequests.SameNames(waitingNames, mine)))
                        {
                            newKey = true;
                            continue;
                        }

                        return new(null, null, await FailAsync(CertHealth.Working,
                            "Another request for this certificate is waiting in HomePort, not one this Rigging made. Rigging looks again later."));
                    case KeyReused:
                        _entry = _entry with { Post = null };
                        continue;
                }

                var (health, text) = Describe(answer);
                if (answer.Status is not null && answer.Code is not (InProgress or RateLimited))
                {
                    _entry = _entry with { Post = null };
                }

                return new(null, null, await FailAsync(health, text, retryAt: RetryAt(answer)));
            }

            return new(null, null, await FailAsync(CertHealth.Problem, "HomePort kept answering the signing request in a way Rigging can't use."));
        }

        /// <summary>
        /// <c>PUT .../chain</c>. Null when the request is gone (404 <c>request-not-found</c>, or 409 <c>request-used</c>
        /// by another certificate), so the caller starts a new one.
        /// </summary>
        private async Task<CertResult?> DeliverAsync(Delivery delivery)
        {
            for (var attempt = 0; attempt < 2; attempt++)
            {
                await AuditAsync("certificates.install", $"{_label}: sent the chain to HomePort");
                var answer = await _client.SendAsync(_url, _token, HttpMethod.Put,
                    HomePortClient.Path("api/admin/v1/certificates/requests/{0}/chain", delivery.RequestId), new { chain = delivery.ChainPem }, ct,
                    idempotencyKey: delivery.IdempotencyKey);
                if (answer.Ok)
                {
                    return await InstalledAsync(answer.ETag);
                }

                if (answer.Code is RequestUsed or AnswerLost)
                {
                    // It may be in already: read it and compare fingerprints.
                    var now = await GetAsync();
                    if (now.Certificate is { } c && (c.Fingerprint == delivery.Fingerprint || c.Previous?.Fingerprint == delivery.Fingerprint))
                    {
                        return await InstalledAsync(now.Answer.ETag);
                    }

                    if (answer.Code == AnswerLost)
                    {
                        delivery = delivery with { IdempotencyKey = Guid.NewGuid().ToString("N") };
                        _entry = _entry with { Delivery = delivery };
                        await SaveEntryAsync();
                        continue;
                    }
                }

                if (answer.Code == LastOne)
                {
                    return await HoldAsync(delivery, answer);
                }

                if (answer.Code is RequestUsed or RequestNotFound)
                {
                    await AuditAsync("certificates.install.refused", $"{_label}: {Describe(answer).Text}");
                    _entry = _entry with { Delivery = null };
                    await SaveEntryAsync();
                    return null;
                }

                var (health, text) = Describe(answer);
                if (health != CertHealth.Working && _entry.Hold is null)
                {
                    // Refused for good: the chain is dropped, so the next try starts with a new request.
                    _entry = _entry with { Delivery = null };
                }

                return await FailAsync(health, text, retryAt: RetryAt(answer));
            }

            return await FailAsync(CertHealth.Working, "HomePort lost its answer twice. Rigging sends the chain again later.");
        }

        /// <summary>
        /// HomePort leaves the request open and won't take the chain yet: it would push out the last valid certificate for
        /// its own address. The chain is kept, and no other is ordered until HomePort would take one. A second refusal
        /// can name another address (HomePort is being moved), which then replaces the first.
        /// </summary>
        private async Task<CertResult> HoldAsync(Delivery delivery, HomePortAnswer answer)
        {
            var (certificate, _) = await GetAsync();
            var name = answer.Name ?? GuessName(certificate?.Previous?.Names, delivery.Names, _url);
            var words = $"{Describe(answer).Text} {Waits(name, answer.Name is not null)}";
            IReadOnlyList<string> seen = name is null ? [] : [.. ValidFor(name, id, await ListAsync() ?? [], owner.Time.GetUtcNow())];
            _entry = _entry with
            {
                Delivery = delivery with { IdempotencyKey = Guid.NewGuid().ToString("N") },
                Hold = new Hold(name, answer.Name is not null, seen, words),
            };
            await AuditAsync("certificates.install.held", $"{_label}: HomePort is holding the new certificate back");
            // No backoff: the hold is what holds it back, and it's due as soon as that lifts.
            return await FailAsync(CertHealth.Problem, words, wait: TimeSpan.Zero);
        }

        // Only a name HomePort gave is shown as fact.
        private static string Waits(string? name, bool told) => name is null
            ? "HomePort didn't say which address it's protecting and Rigging can't tell, so it doesn't try again by itself: add a certificate for that address in HomePort, then press Renew now."
            : $"Rigging keeps the new certificate and sends it again once HomePort has another one for {(told ? name : "that address")}, or when you press Renew now.";

        private async Task<IReadOnlyList<HomePortCertificate>?> ListAsync()
        {
            var answer = await _client.SendAsync(_url, _token, HttpMethod.Get, HomePortClient.CertificatesPath, null, ct);
            return answer.Ok ? HomePortCertificateJson.Read<HomePortCertificateList>(answer.Root)?.Certificates : null;
        }

        private async Task<CertResult> InstalledAsync(string? etag)
        {
            _entry = _entry with { Delivery = null, Hold = null, Post = null };
            if (_entry.DeletePrevious is { } delete)
            {
                // Otherwise something else may have come in between: read it again and check the fingerprint first.
                _entry = _entry with { DeletePrevious = delete with { ETag = _replacesCompromised ? etag : null } };
            }

            await SaveEntryAsync();
            await AuditAsync(RenewedAction, $"{_label}: HomePort took the new certificate");
            return _entry.DeletePrevious is not null ? await DeletePreviousAsync() : await DoneAsync("HomePort took the new certificate.");
        }

        /// <summary>
        /// <c>DELETE .../previous</c> with the <c>ETag</c> from the <c>PUT</c>. On 412 it reads the certificate again and
        /// deletes only while <c>previous</c> is still the compromised one.
        /// </summary>
        private async Task<CertResult> DeletePreviousAsync()
        {
            var delete = _entry.DeletePrevious!;
            var etag = delete.ETag;
            for (var attempt = 0; attempt < 3; attempt++)
            {
                if (etag is null)
                {
                    var read = await GetAsync();
                    if (read.Certificate?.Fingerprint == delete.Fingerprint)
                    {
                        // Not replaced yet: the compromised key is still the one in use.
                        return await FailAsync(CertHealth.Working, "The compromised key is still in use. Rigging replaces it first, then destroys it.");
                    }

                    if (read.Answer.Ok && read.Certificate?.Previous?.Fingerprint != delete.Fingerprint)
                    {
                        return await DeletedAsync("The compromised key was already gone.");
                    }

                    etag = read.Answer.ETag;
                    if (etag is null)
                    {
                        break;
                    }
                }

                await AuditAsync("certificates.delete-previous", $"{_label}: asked HomePort to destroy the previous key (fingerprint {delete.Fingerprint[..Math.Min(16, delete.Fingerprint.Length)]}…)");
                var answer = await _client.SendAsync(_url, _token, HttpMethod.Delete,
                    HomePortClient.Path("api/admin/v1/certificates/{0}/previous", id), null, ct, ifMatch: etag);
                if (answer.Ok)
                {
                    return await DeletedAsync("HomePort took the new certificate and destroyed the compromised key.");
                }

                if (answer.Code == NoPrevious)
                {
                    return await DeletedAsync("HomePort took the new certificate; the compromised key was already gone.");
                }

                if (answer.Code == PreconditionFailed || answer.StatusCode == 412)
                {
                    // Something changed meanwhile: read it again rather than trust the 412's ETag alone.
                    etag = null;
                    continue;
                }

                var (health, text) = Describe(answer);
                return await FailAsync(health == CertHealth.Ok ? CertHealth.Problem : health,
                    $"The new certificate is in, but the compromised key couldn't be destroyed: {text}", retryAt: RetryAt(answer));
            }

            return await FailAsync(CertHealth.Working, "The new certificate is in, but HomePort's certificate kept changing, so the compromised key is still there. Rigging tries again later.");
        }

        private async Task<CertResult> DeletedAsync(string message)
        {
            _entry = _entry with { DeletePrevious = null };
            await AuditAsync("certificates.delete-previous.done", $"{_label}: {message}");
            return await DoneAsync(message);
        }

        private async Task<(HomePortCertificate? Certificate, HomePortAnswer Answer)> GetAsync()
        {
            var answer = await _client.SendAsync(_url, _token, HttpMethod.Get, HomePortClient.Path("api/admin/v1/certificates/{0}", id), null, ct);
            return (answer.Ok ? HomePortCertificateJson.Read<HomePortCertificate>(answer.Root) : null, answer);
        }

        private async Task<CertResult> DoneAsync(string message)
        {
            _entry = _entry with { Health = CertHealth.Ok, Message = message, At = owner.Time.GetUtcNow(), NextTry = null };
            await SaveEntryAsync();
            return new(CertHealth.Ok, message);
        }

        private async Task<CertResult> FailAsync(CertHealth health, string message, DateTimeOffset? retryAt = null, TimeSpan? wait = null)
        {
            if (_test)
            {
                // Someone is watching: no alert, and nothing waits longer because of it.
                await AuditAsync(TestAction, $"{_label}: Test failed: {message}");
                return new(health, $"Test failed: {message}");
            }

            var now = owner.Time.GetUtcNow();
            var next = now + (wait ?? (health == CertHealth.Working ? TimeSpan.FromMinutes(15) : Backoff));
            _entry = _entry with { Health = health, Message = message, At = now, NextTry = retryAt is { } at && at > next ? at : next };
            await SaveEntryAsync();
            // Something Rigging fixes by itself is audited, not alerted.
            await AuditAsync(health == CertHealth.Working ? "certificates.waiting" : FailedAction, $"{_label}: {message}");
            return new(health, message);
        }

        private DateTimeOffset? RetryAt(HomePortAnswer answer) =>
            answer.RetryAfter is { } wait && wait > TimeSpan.Zero && wait < TimeSpan.FromDays(1) ? owner.Time.GetUtcNow() + wait : null;

        // A test's only mark on the entry, kept apart from what a real renewal reads: the names it asked HomePort for,
        // and that a name never ordered for real isn't for the scheduled run to order.
        private async Task SaveTestAsync(IReadOnlyList<string> names, bool hasCertificate)
        {
            var stored = _state.Entries.GetValueOrDefault(EntryKey(portalId, id));
            var entry = (stored ?? new CertEntry()) with
            {
                TestNames = names,
                TestOnly = stored?.TestOnly == true || (stored is null && !hasCertificate),
            };
            _state = _state with { Entries = new Dictionary<string, CertEntry>(_state.Entries, StringComparer.Ordinal) { [EntryKey(portalId, id)] = entry } };
            await SaveAsync(_db, _state, owner.Time.GetUtcNow(), CancellationToken.None);
        }

        private async Task SaveEntryAsync()
        {
            if (_test)
            {
                return;
            }

            _state = _state with { Entries = new Dictionary<string, CertEntry>(_state.Entries, StringComparer.Ordinal) { [EntryKey(portalId, id)] = _entry } };
            await SaveAsync(_db, _state, owner.Time.GetUtcNow(), CancellationToken.None);
        }

        private async Task AuditAsync(string action, string details)
        {
            AuditLog.Add(_db, actor.Name, action, details, actor.Address);
            await _db.SaveChangesAsync(CancellationToken.None);
        }

        private static string Day(DateTimeOffset at) => at.UtcDateTime.ToString("d MMM yyyy HH:mm 'UTC'", CultureInfo.InvariantCulture);
    }
}

/// <summary>What Rigging keeps about its certificates: public facts only (names, fingerprints, chains), never a key.</summary>
internal sealed record CertState
{
    public Dictionary<string, CertEntry> Entries { get; init; } = new(StringComparer.Ordinal);

    /// <summary>Every order sent in the last 7 days, by exact name set, for Let's Encrypt's limit.</summary>
    public List<IssuedSet> Issued { get; init; } = [];
}

internal sealed record IssuedSet(string NameSet, DateTimeOffset At);

internal sealed record CertEntry
{
    public IReadOnlyList<string>? Names { get; init; }
    public CertHealth Health { get; init; }
    public string? Message { get; init; }
    public DateTimeOffset? At { get; init; }
    public DateTimeOffset? NextTry { get; init; }

    /// <summary>The <c>Idempotency-Key</c> of a POST whose answer didn't come, kept for the same request.</summary>
    public PostKey? Post { get; init; }

    /// <summary>A chain Rigging got and hasn't delivered yet (public).</summary>
    public Delivery? Delivery { get; init; }

    /// <summary>
    /// HomePort answered <c>certificates.last-one</c>. It outlives the chain and every later error: only an installed
    /// certificate ends it.
    /// </summary>
    public Hold? Hold { get; init; }

    /// <summary>A compromised key to destroy once the new certificate is in.</summary>
    public PreviousToDelete? DeletePrevious { get; init; }

    /// <summary>A new id that has only had test orders: the scheduled run leaves it until someone asks for the real one.</summary>
    public bool TestOnly { get; init; }

    /// <summary>The names the last test asked HomePort for, so a waiting request for them is known as Rigging's.</summary>
    public IReadOnlyList<string>? TestNames { get; init; }
}

internal sealed record PostKey(string Key, string Signature, DateTimeOffset At);

internal sealed record Delivery(string RequestId, string ChainPem, string Fingerprint, IReadOnlyList<string> Names, string IdempotencyKey);

/// <summary>Why a chain is held back (<c>certificates.last-one</c>).</summary>
/// <param name="Name">The public name another certificate has to cover, or null when Rigging can't know it.</param>
/// <param name="Told">Whether HomePort gave the name, rather than Rigging taking it from the address it uses.</param>
/// <param name="Seen">The fingerprints of the valid certificates for it when HomePort refused: none of them helped.</param>
/// <param name="Words">What to show: HomePort's words and what Rigging does.</param>
internal sealed record Hold(string? Name, bool Told, IReadOnlyList<string> Seen, string Words);

internal sealed record PreviousToDelete(string Fingerprint, string? ETag);
