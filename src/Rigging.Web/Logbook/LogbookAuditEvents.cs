using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Alerts;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Hosting;

namespace Rigging.Web.Logbook;

/// <summary>
/// Rigging's A and B events (docs/design-events.md §4), made from the audit log: every change they cover is audited in
/// the same save as the change itself, whichever code made it. Only names Rigging owns leave: never a channel's address, a
/// token, a key or a typed value. Three things aren't audited where they change, so they're compared instead: the alert
/// channels, and the frame ancestors and break-glass networks set in Compose.
/// </summary>
internal sealed partial class LogbookAuditEvents(
    SignInSettings signIn, HostingSettings hosting, AlertSettingsStore alerts, LocalSignInStore mail, IDataProtectionProvider protection,
    TimeProvider time) : ILogbookProducer
{
    public const string ChannelsKey = "logbook.channels";
    public const string FramingKey = "logbook.framing";
    public const string NetworksKey = "logbook.networks";
    public const string ProxiesKey = "logbook.proxies";
    // Settings of Rigging's that "security.weakened" names; the Confirm it's you ones are in ConfirmPolicy.Weakenings.
    private const string TrustedProxiesSetting = "trusted-proxies";
    private const string Purpose = "Rigging.Logbook.Channels";
    // The service reads inside a write transaction, so a batch stays small: the rest follow on the next rounds.
    public const int Batch = 100;
    private const string Admins = "/settings/users";
    private const string SignIn = "/settings/sign-in";
    private const string Portals = "/settings/portals";
    private const string Address = "/settings/address";
    private static readonly string[] ProtectedImages = ["protected-images"];
    // Before the fingerprint in host.paired's audit detail.
    public const string PairedFingerprint = "; fingerprint ";

    public async Task<LogbookBatch> ReadAsync(RiggingDb db, long after, CancellationToken ct)
    {
        var entries = await db.Audit.AsNoTracking().Where(a => a.Id > after).OrderBy(a => a.Id).Take(Batch).ToListAsync(ct);
        var events = new List<(LogbookDraft, DateTimeOffset)>();
        foreach (var entry in entries)
        {
            foreach (var draft in Map(entry))
            {
                events.Add((draft, entry.At));
            }
        }

        events.AddRange((await ChannelChangesAsync(db, entries, ct)).Select(d => (d, time.GetUtcNow())));
        events.AddRange((await FramingChangesAsync(db, ct)).Select(d => (d, time.GetUtcNow())));
        events.AddRange((await NetworksWidenedAsync(db, ct)).Select(d => (d, time.GetUtcNow())));
        events.AddRange((await ProxiesWidenedAsync(db, ct)).Select(d => (d, time.GetUtcNow())));
        return new LogbookBatch(events, entries.Count > 0 ? entries[^1].Id : after);
    }

    private static IReadOnlyList<LogbookDraft> Map(AuditEntry entry)
    {
        var details = entry.Details ?? "";
        var by = Who(entry.Actor);
        switch (entry.Action)
        {
            case "host.paired":
            {
                // The actor is the agent itself: "agent <name> (<id>)".
                if (Agent().Match(entry.Actor) is not { Success: true } agent)
                {
                    return [];
                }

                var id = agent.Groups["id"].Value;
                var mark = details.LastIndexOf(PairedFingerprint, StringComparison.Ordinal);
                var words = mark < 0 ? null : details[(mark + PairedFingerprint.Length)..];
                return [Of(LogbookCatalogue.HostPaired, "host/" + id,
                    ("hostId", id), ("hostName", LogbookBuilder.Name(agent.Groups["name"].Value)),
                    ("rePaired", details.StartsWith("re-paired", StringComparison.Ordinal)), ("fingerprint", words), ("link", "/hosts/" + id))];
            }

            case "host.removed":
            {
                if (Agent().Match(details) is not { Success: true } agent)
                {
                    return [];
                }

                var id = agent.Groups["id"].Value;
                return [Of(LogbookCatalogue.HostRemoved, "host/" + id,
                    ("hostId", id), ("hostName", LogbookBuilder.Name(agent.Groups["name"].Value)), ("by", by), ("link", "/hosts"))];
            }

            // What Rigging may change on a host. A waiting change counts when it's asked for; cancelling one isn't a change.
            case AgentOps.StackSettings:
            {
                if (HostSetting().Match(details) is not { Success: true } set)
                {
                    return [];
                }

                var id = set.Groups["id"].Value;
                var kind = set.Groups["kind"].Value;
                (string, object?)[] of = [("hostId", id), ("hostName", LogbookBuilder.Name(set.Groups["name"].Value))];
                return kind switch
                {
                    StackSettingKinds.WritesOn or StackSettingKinds.WritesOff or StackSettingKinds.UpdatesOn or StackSettingKinds.UpdatesOff
                        or StackSettingKinds.AddFolder or StackSettingKinds.RemoveFolder =>
                    [
                        Of(LogbookCatalogue.DockerChanged, "host/" + id, [.. of,
                            ("writePath", kind == StackSettingKinds.WritesOn ? "enabled" : kind == StackSettingKinds.WritesOff ? "disabled" : "changed"),
                            ("by", by), ("link", "/hosts/" + id)]),
                    ],
                    StackSettingKinds.AddProtected or StackSettingKinds.RemoveProtected =>
                    [
                        Of(LogbookCatalogue.PolicyChanged, "host/" + id, [.. of,
                            ("settings", ProtectedImages), ("by", by), ("link", "/hosts/" + id)]),
                    ],
                    _ => [],
                };
            }

            case "settings.homeport.url":
                return [HomePort("url", details == "cleared" ? "removed" : "changed", by)];
            case "settings.homeport.token":
                return [HomePort("read-token", details == "removed" ? "removed" : "changed", by)];
            // "<name> at <address>[, address kept][, token replaced|removed]". The name is typed, so only the ending counts.
            case "settings.portal":
            {
                var token = details.EndsWith(", token replaced", StringComparison.Ordinal) ? "changed"
                    : details.EndsWith(", token removed", StringComparison.Ordinal) ? "removed" : null;
                var rest = token is null ? details : details[..details.LastIndexOf(", token ", StringComparison.Ordinal)];
                var drafts = new List<LogbookDraft>();
                if (!rest.EndsWith(", address kept", StringComparison.Ordinal))
                {
                    drafts.Add(HomePort("url", "changed", by));
                }

                if (token is not null)
                {
                    drafts.Add(HomePort("read-token", token, by));
                }

                return drafts;
            }
            case "settings.portal.removed":
                return [HomePort("url", "removed", by)];
            case LogbookService.TokenAction:
                return details switch
                {
                    "added" => [HomePort("events-token", "added", by)],
                    "replaced" => [HomePort("events-token", "changed", by)],
                    "address saved" => [HomePort("url", "changed", by)],
                    _ => [],
                };

            // "disconnected" is queued by the disconnect itself, while it can still be sent.
            case LogbookService.PairedAction:
                return [Logbook("registered", details)];
            case LogbookService.ApprovedAction:
                return [Logbook("approved", details)];
            case LogbookService.RevokedAction:
                return [Logbook("revoked", details)];

            case "settings.dns":
                return [Dns(ProviderCatalog.AzureDns, "changed", by)];
            case "connections.save":
            case "connections.delete":
            {
                // A save starts with the kind, a removal with the connection's id, which starts with the kind.
                var kind = new[] { ProviderCatalog.AzureDns, ProviderCatalog.DuckDns }.FirstOrDefault(k =>
                    details.StartsWith(k + " ", StringComparison.Ordinal) || details.StartsWith(k + "-", StringComparison.Ordinal));
                return kind is null ? [] : [Dns(kind, entry.Action == "connections.delete" ? "removed" : "changed", by)];
            }

            case "admin.created":
            case "admin.jit-created":
                return [Admin(details, "created", entry.Actor)];
            case "admin.approved":
                // The command line approving an admin who wasn't waiting gives them a new sign-in code.
                return [Admin(details, details.Contains("new enrollment code", StringComparison.Ordinal) ? "link-replaced" : "jit-approved", entry.Actor)];
            case "admin.enabled":
                return [Admin(details, "re-enabled", entry.Actor)];
            case "admin.disabled":
                return [Admin(details, "disabled", entry.Actor)];
            // The provider or directory no longer grants access: "admin <name>: <reason>".
            case "admin.recheck.ended":
                return [Admin(details, "deprovisioned", entry.Actor)];
            // Linking a name that had no account makes one.
            case "admin.linked":
                return [Admin(details, NewAccount().IsMatch(details) ? "created" : "link-replaced", entry.Actor)];
            case "admin.password.reset":
            case "admin.totp.reset":
                return [Admin(details, "link-replaced", entry.Actor)];
            case "admin.unlinked":
                return [Admin(details, details.EndsWith(", deprovisioned", StringComparison.Ordinal) ? "deprovisioned" : "link-replaced", entry.Actor)];

            // A password with Rigging's own code, not a provider or the directory.
            case "admin.signin" when details is SignInFlow.PasswordSignIn or SignInFlow.PasswordBesideSignOn:
            {
                return [Of(LogbookCatalogue.BreakGlassUsed, "rigging",
                    ("kind", details == SignInFlow.PasswordBesideSignOn ? "break-glass" : "local-admin"), ("admin", by),
                    ("client", ClientAddress.Key(IPAddress.TryParse(entry.Address, out var ip) ? ip : null)), ("link", Admins))];
            }

            case "signin.sso.disabled":
                return [Provider("sso", "sso-off", by)];
            case "signin.sso.enabled":
                return [Provider("sso", "sso-on", by)];
            case "settings.signin.provider":
            {
                var parts = details.Split(": ", 2);
                var change = parts.Length < 2 ? "changed" : parts[1] == "deleted" ? "removed"
                    : parts[1].StartsWith("added", StringComparison.Ordinal) ? "added" : "changed";
                return [Provider(parts[0], change, by)];
            }

            case "settings.signin.certificate":
                return [Provider(details.Split(':')[0], "changed", by)];
            case "settings.signin.ldap":
            case "settings.signin.ldap-ca":
                return [Provider("ldap", "changed", by)];
            case "settings.signin.local":
                return [Provider("local", "changed", by)];
            case "settings.signin.auto":
                return [Provider(details is "" or "off" ? "sso" : details, "changed", by)];
            case "settings.signin.imported":
                return [.. details.Split(", ", StringSplitOptions.RemoveEmptyEntries).Select(id => Provider(id, "added", by))];

            case "settings.hosting.frame-ancestor.added":
                return [Framing("added", by)];
            case "settings.hosting.frame-ancestor.removed":
                return [Framing("removed", by)];
            case "settings.hosting.full-app.on":
            case "settings.hosting.full-app.off":
                return [Framing("changed", by)];
            // Removing a trusted proxy only makes things stricter, and adding what was already covered changes nothing.
            case "settings.hosting.trusted-proxy.added" when !details.EndsWith(HostingSettings.ProxyAlreadyTrusted, StringComparison.Ordinal):
                return [Weakened(TrustedProxiesSetting,
                    details.EndsWith(HostingSettings.NoProxiesBefore, StringComparison.Ordinal) ? "none" : "listed", "listed", by)];
            // The list after the mark is Rigging's own words: "<name> <before> to <after>, ...".
            case StepUp.WeakenedAction:
            {
                var mark = details.LastIndexOf(StepUp.WeakerMark, StringComparison.Ordinal);
                return mark < 0 ? [] :
                [
                    .. details[(mark + StepUp.WeakerMark.Length)..].Split(", ").Select(w => w.Split(' '))
                        .Where(w => w.Length == 4).Select(w => Weakened(w[0], w[1], w[3], by)),
                ];
            }

            case "dock.paired":
                return [Of(LogbookCatalogue.DockChanged, "rigging", ("change", "paired"), ("by", by), ("link", Address))];
            case "dock.unpaired":
                return [Of(LogbookCatalogue.DockChanged, "rigging", ("change", "unpaired"), ("by", by), ("link", Address))];

            default:
                return [];
        }
    }

    // ---- The two compared states ----

    private sealed record Channels(string? Email, string? Webhook, string? Push);

    private async Task<IReadOnlyList<LogbookDraft>> ChannelChangesAsync(RiggingDb db, List<AuditEntry> entries, CancellationToken ct)
    {
        var config = await alerts.ReadAsync(db, ct);
        var settings = config.Settings;
        string? email = null;
        if (settings.Email.Enabled)
        {
            var to = await AlertChannels.RecipientsAsync(db, [.. settings.Email.AdminIds], ct);
            var smtp = mail.Current;
            email = Hash([.. to.Select(r => r.Address), smtp.MailHost, smtp.MailPort.ToString(CultureInfo.InvariantCulture),
                smtp.MailSecurity.ToString(), smtp.MailUserName, smtp.MailFrom, smtp.MailPasswordProtected]);
        }

        var now = new Channels(email,
            settings.Webhook.Enabled
                ? Hash([config.Secrets.WebhookUrl, config.Secrets.WebhookSecret, settings.Webhook.AllowLan.ToString()]) : null,
            settings.Ntfy.Enabled
                ? Hash([settings.Ntfy.Server, config.Secrets.NtfyTopic, config.Secrets.NtfyToken, settings.Ntfy.AllowLan.ToString()]) : null);

        var protector = protection.CreateProtector(Purpose);
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == ChannelsKey, ct);
        Channels? before = null;
        if (row?.ProtectedValue is { Length: > 0 } stored)
        {
            try
            {
                before = JsonSerializer.Deserialize<Channels>(protector.Unprotect(stored));
            }
            catch (CryptographicException)
            {
                // The Data Protection keys were replaced: start over from what's there now.
            }
        }

        if (before == now)
        {
            return [];
        }

        if (row is null)
        {
            row = new Setting { Key = ChannelsKey };
            db.Settings.Add(row);
        }

        row.ProtectedValue = protector.Protect(JsonSerializer.Serialize(now));
        row.UpdatedAt = time.GetUtcNow();
        if (before is null)
        {
            return [];
        }

        // What's compared is how things are now. A name is given only when this batch reaches the end of the log and one
        // admin made every save in it that could have done this; behind a backlog, an old save isn't evidence.
        var actors = entries.Count >= Batch ? [] : entries
            .Where(e => e.Action == AlertSettingsStore.SavedAction || e.Action is "settings.signin.local" or "account.email")
            .Select(e => e.Actor).Distinct(StringComparer.Ordinal).ToList();
        var who = actors.Count == 1 ? Who(actors[0]) : "system";
        return [.. new[] { ("email", before.Email, now.Email), ("webhook", before.Webhook, now.Webhook), ("push", before.Push, now.Push) }
            .Where(c => c.Item2 != c.Item3)
            .Select(c => Of(LogbookCatalogue.ChannelChanged, "rigging", ("channel", c.Item1),
                ("change", c.Item2 is null ? "added" : c.Item3 is null ? "removed" : "changed"), ("by", who), ("link", "/settings/alerts")))];
    }

    // Length-prefixed, so two different lists can't hash alike.
    private static string Hash(IReadOnlyList<string?> values) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
        string.Concat(values.Select(v => string.Create(CultureInfo.InvariantCulture, $"{v?.Length ?? -1}:{v}"))))));

    // Compose's frame ancestors are read at startup and audited nowhere, so the last ones seen are kept.
    private async Task<IReadOnlyList<LogbookDraft>> FramingChangesAsync(RiggingDb db, CancellationToken ct)
    {
        // Whether a site gets everything inside the frame is part of it: turning that on or off is a change.
        var now = hosting.FrameAncestorEntries.Where(e => e.FromCompose)
            .Select(e => e.FullApp ? e.Value + " (full app)" : e.Value).Order(StringComparer.Ordinal).ToArray();
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == FramingKey, ct);
        var before = row?.Value is { } json ? JsonSerializer.Deserialize<string[]>(json) : null;
        if (before is not null && before.SequenceEqual(now))
        {
            return [];
        }

        if (row is null)
        {
            row = new Setting { Key = FramingKey };
            db.Settings.Add(row);
        }

        row.Value = JsonSerializer.Serialize(now);
        row.UpdatedAt = time.GetUtcNow();
        if (before is null)
        {
            return [];
        }

        var added = now.Except(before, StringComparer.Ordinal).Any();
        var removed = before.Except(now, StringComparer.Ordinal).Any();
        // A site with its permission changed counts on both sides, and is "changed".
        return [Of(LogbookCatalogue.FramingChanged, "rigging", ("what", "frame-ancestors"),
            ("change", added && !removed ? "added" : removed && !added ? "removed" : "changed"), ("link", Address))];
    }

    // LocalNetworks says where local admins may sign in from, and is read from configuration only. A network with any
    // address that wasn't allowed at the last look is a widening; "any" is every network.
    private async Task<IReadOnlyList<LogbookDraft>> NetworksWidenedAsync(RiggingDb db, CancellationToken ct)
    {
        string[] now = signIn.LocalNetworks is { } networks
            ? [.. networks.Select(n => n.ToString()).Order(StringComparer.Ordinal)]
            : ["0.0.0.0/0", "::/0"];
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == NetworksKey, ct);
        var before = row?.Value is { } json ? JsonSerializer.Deserialize<string[]>(json) : null;
        if (before is not null && before.SequenceEqual(now))
        {
            return [];
        }

        if (row is null)
        {
            row = new Setting { Key = NetworksKey };
            db.Settings.Add(row);
        }

        row.Value = JsonSerializer.Serialize(now);
        row.UpdatedAt = time.GetUtcNow();
        var allowed = before?.Select(n => IPNetwork.Parse(n)).ToArray();
        var added = allowed is null ? [] : now.Where(n => !Covered(IPNetwork.Parse(n), allowed)).Take(16).ToArray();
        return added.Length == 0 ? [] :
        [
            Of(LogbookCatalogue.BreakGlassWidened, "rigging", ("added", added), ("by", "configuration"), ("link", Admins)),
        ];
    }

    // Rigging:TrustedProxies is read at startup and audited nowhere. One that wasn't trusted at the last look, from
    // Compose or from Settings, is a weakening; one added in Settings has its own audit entry.
    private async Task<IReadOnlyList<LogbookDraft>> ProxiesWidenedAsync(RiggingDb db, CancellationToken ct)
    {
        var entries = hosting.TrustedProxyEntries;
        string[] now = [.. entries.Select(e => e.Value).Order(StringComparer.Ordinal)];
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == ProxiesKey, ct);
        var before = row?.Value is { } json ? JsonSerializer.Deserialize<string[]>(json) : null;
        if (before is not null && before.SequenceEqual(now))
        {
            return [];
        }

        if (row is null)
        {
            row = new Setting { Key = ProxiesKey };
            db.Settings.Add(row);
        }

        row.Value = JsonSerializer.Serialize(now);
        row.UpdatedAt = time.GetUtcNow();
        if (before is null)
        {
            return [];
        }

        var trusted = before.Select(n => IPNetwork.Parse(n)).ToArray();
        return entries.Any(e => e.FromCompose && !Covered(IPNetwork.Parse(e.Value), trusted))
            ? [Weakened(TrustedProxiesSetting, trusted.Length == 0 ? "none" : "listed", "listed", null)]
            : [];
    }

    // Whether every address of the network is in one of the allowed ranges, or in several of them together.
    internal static bool Covered(IPNetwork network, IReadOnlyList<IPNetwork> allowed)
    {
        var (first, last) = Range(network);
        foreach (var (from, to) in allowed.Where(a => a.BaseAddress.AddressFamily == network.BaseAddress.AddressFamily)
            .Select(Range).OrderBy(r => r.First))
        {
            if (from > first)
            {
                return false;
            }

            if (to >= last)
            {
                return true;
            }

            if (to >= first)
            {
                first = to + 1;
            }
        }

        return false;
    }

    private static (UInt128 First, UInt128 Last) Range(IPNetwork network)
    {
        var bytes = network.BaseAddress.GetAddressBytes();
        UInt128 first = 0;
        foreach (var b in bytes)
        {
            first = (first << 8) | b;
        }

        var hostBits = (bytes.Length * 8) - network.PrefixLength;
        return (first, first | (hostBits >= 128 ? UInt128.MaxValue : (UInt128.One << hostBits) - 1));
    }

    // ---- Drafts ----

    private static LogbookDraft Of(string type, string subject, params (string Name, object? Value)[] data) =>
        LogbookDraft.Important(type, subject, data);

    private static string Who(string actor) => LogbookBuilder.Name(LogbookService.ByName(actor));

    // A routine alert, not an A or B event (C5 §8.3). "by" is left out only for what was read from configuration.
    private static LogbookDraft Weakened(string setting, string before, string after, string? by) =>
        new(LogbookEnvelope.WeakenedType, "alert", setting, [("setting", setting), ("by", by), ("before", before), ("after", after)]);

    private static LogbookDraft HomePort(string what, string change, string by) =>
        Of(LogbookCatalogue.HomePortChanged, "rigging", ("what", what), ("change", change), ("by", by), ("link", Portals));

    private static LogbookDraft Logbook(string change, string details) =>
        Of(LogbookCatalogue.LogbookChanged, "rigging", ("change", change),
            ("keyId", details.StartsWith("key ", StringComparison.Ordinal) ? details[4..] : null), ("link", Portals));

    private static LogbookDraft Dns(string provider, string change, string by) =>
        Of(LogbookCatalogue.DnsChanged, "rigging", ("provider", provider), ("change", change), ("by", by), ("link", "/settings/dns"));

    private static LogbookDraft Provider(string provider, string change, string by) =>
        Of(LogbookCatalogue.ProviderChanged, "rigging",
            ("provider", LogbookBuilder.Name(provider)), ("change", change), ("by", by), ("link", SignIn));

    private static LogbookDraft Framing(string change, string by) =>
        Of(LogbookCatalogue.FramingChanged, "rigging", ("what", "frame-ancestors"), ("change", change), ("by", by), ("link", Address));

    // Admin entries start "admin <name>". "by" is left out when nobody signed in did it.
    private static LogbookDraft Admin(string details, string change, string actor)
    {
        var name = details.StartsWith("admin ", StringComparison.Ordinal) ? details[6..].Split([' ', ',', ':'], 2)[0] : null;
        return Of(LogbookCatalogue.AdminChanged, "rigging", ("admin", LogbookBuilder.Name(name)), ("change", change),
            ("by", actor.StartsWith("admin ", StringComparison.Ordinal) ? Who(actor) : null), ("link", Admins));
    }

    [GeneratedRegex("^agent (?<name>.*) \\((?<id>[0-9a-f]{20})\\)\\z", RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex Agent();

    // StacksService's audit detail: "agent <name> (<id>): [cancel ]<kind> <value>: <outcome>". A cancellation reads as the
    // kind "cancel", which raises nothing. The value is typed, so nothing is read from it. "not confirmed" counts like
    // "done": the host may have the change.
    [GeneratedRegex("^agent (?<name>.*?) \\((?<id>[0-9a-f]{20})\\): (?<kind>[a-z-]+) .*: (?:done|not confirmed)\\z",
        RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex HostSetting();

    [GeneratedRegex("^admin [^ ]+ \\(new account\\) to ", RegexOptions.CultureInvariant)]
    private static partial Regex NewAccount();
}
