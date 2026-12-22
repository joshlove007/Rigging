using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Agents;
using Rigging.Web.Api;
using Rigging.Web.Data;
using Rigging.Web.Hosting;
using Rigging.Web.Settings;
using Rigging.Web.Status;

namespace Rigging.Web.Mcp;

/// <summary>One line of the setup checklist. <see cref="Id"/> is stable; <see cref="Text"/> is for people.</summary>
public sealed record SetupCheck(string Id, bool Ok, string Text);

public sealed record DiagnosedHost(string Id, string Name, bool Connected, DateTimeOffset? LastSeenAt, string? AgentVersion);

public sealed record HomePortDiagnosis(bool UrlSet, bool TokenSet, bool? Reachable, int? GateApps, int? Tabs, string? Problem);

/// <summary>What <c>rigging_diagnose</c> answers: typed facts only, so no setting or secret can leak through it.</summary>
public sealed record Diagnosis(
    string Version,
    IReadOnlyList<SetupCheck> Checks,
    bool PublicUrlSet,
    bool PublicUrlHttps,
    int TrustedProxies,
    int FrameAncestors,
    int Admins,
    int AdminsWithoutTotp,
    int ActiveApiTokens,
    HomePortDiagnosis HomePort,
    IReadOnlyList<DiagnosedHost> Hosts);

/// <summary>The setup checklist behind <c>rigging_overview</c> and <c>rigging_diagnose</c>.</summary>
internal static class SetupChecks
{
    public static async Task<Diagnosis> DiagnoseAsync(IServiceProvider services, AppStatusList statuses, CancellationToken ct)
    {
        var db = services.GetRequiredService<RiggingDb>();
        var config = services.GetRequiredService<IConfiguration>();
        var publicUrl = services.GetRequiredService<PublicUrl>();
        var now = services.GetRequiredService<TimeProvider>().GetUtcNow();

        var admins = await db.Admins.AsNoTracking().Where(a => !a.Disabled)
            .Select(a => new { HasTotp = a.TotpSecretProtected != null }).ToListAsync(ct);
        var activeTokens = await db.ApiTokens.CountAsync(t => t.RevokedAt == null && t.ExpiresAt > now, ct);
        var hosts = await services.GetRequiredService<Hosts>().ListAsync(db, ct);
        var homePortUrl = await HomePortSettings.GetUrlTextAsync(db, ct);
        var homePortToken = await HomePortSettings.HasTokenAsync(db, ct);
        var homePort = statuses.HomePort;
        var https = publicUrl.Base?.Scheme == Uri.UriSchemeHttps;
        var proxies = TrustedProxies.Entries(config).Length;
        var ancestors = SecurityHeaders.FrameAncestors(config);
        var frameAncestors = ancestors == "'none'" ? 0 : ancestors.Split(' ').Length;

        var homePortDiagnosis = new HomePortDiagnosis(
            homePortUrl is not null,
            homePortToken,
            homePort is null ? null : homePort.GateApps is not null,
            homePort?.GateApps?.Count,
            homePort?.Tabs?.Count,
            homePort?.Problem);

        var withoutTotp = admins.Count(a => !a.HasTotp);
        var stale = hosts.Where(h => !h.Connected).ToList();
        List<SetupCheck> checks =
        [
            new("public-url", publicUrl.IsConfigured, publicUrl.IsConfigured
                ? "Rigging:PublicUrl is set."
                : "Set Rigging:PublicUrl (env Rigging__PublicUrl) to the address people and agents use to reach Rigging."),
            new("admin-totp", admins.Count > 0 && withoutTotp == 0, admins.Count == 0
                ? "No admin yet: run 'create-admin' in the container."
                : withoutTotp == 0 ? "Every admin has two-factor sign-in." : $"{withoutTotp} admin(s) haven't finished setting up two-factor sign-in."),
            new("homeport", homePortUrl is not null && homePortToken, homePortUrl is not null && homePortToken
                ? "HomePort's address and a read-only token are saved."
                : "Save HomePort's address and a read-only API token in Settings, so Rigging can see routes and tabs."),
            new("homeport-reachable", homePort?.GateApps is not null, homePort is null
                ? "HomePort isn't set up, so it wasn't checked."
                : homePort.GateApps is not null ? "HomePort answered with its gate apps." : "HomePort couldn't be read; see homePort.problem."),
            new("hosts", hosts.Count > 0, hosts.Count > 0
                ? $"{hosts.Count} host(s) paired."
                : "Pair a host: start the Rigging agent on it with a pairing code from the Hosts page."),
            new("hosts-connected", hosts.Count > 0 && stale.Count == 0, stale.Count == 0
                ? "Every paired host is connected."
                : $"{stale.Count} paired host(s) aren't connected now; see hosts for when each was last seen."),
            new("trusted-proxies", !https || proxies > 0, !https
                ? "Rigging:PublicUrl isn't https, so no proxy is expected."
                : proxies > 0 ? $"{proxies} trusted proxy entr(ies) set." : "Rigging:PublicUrl is https but Rigging:TrustedProxies is empty: if a proxy ends TLS, set it to the proxy's address."),
        ];

        return new Diagnosis(
            RiggingVersion.Current, checks, publicUrl.IsConfigured, https, proxies, frameAncestors, admins.Count, withoutTotp,
            activeTokens, homePortDiagnosis,
            [.. hosts.Select(h => new DiagnosedHost(h.Id, h.Name, h.Connected, h.LastSeenAt, h.AgentVersion))]);
    }
}
