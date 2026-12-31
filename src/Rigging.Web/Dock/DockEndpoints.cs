using System.Reflection;
using Microsoft.AspNetCore.Authentication;
using Rigging.Contracts;
using Rigging.Web.Api;
using Rigging.Web.Auth;

namespace Rigging.Web.Dock;

public sealed record DockIcon(string Src, string Sizes, string Type);

public sealed record DockEmbed(string Url, bool SameSiteRequired, string? HostGate = null);

public sealed record DockSection(string Id, string Label, string Path, string? Requires = null, string? Icon = null);

public sealed record DockLink(string Rel, string Path, string? Label = null);

public sealed record DockSearchSpec(int MaxResults, int TimeoutMs, int MinQueryLength);

public sealed record DockPairingSpec(string Url);

/// <summary>The Dock app manifest (HomePort <c>docs/dock/protocol.md</c> §11): static, public and anonymous.</summary>
public sealed record DockManifest(
    int ManifestVersion,
    IReadOnlyList<int> SupportedVersions,
    string Id,
    string Name,
    string Version,
    string Description,
    IReadOnlyList<DockIcon> Icons,
    DockEmbed Embed,
    IReadOnlyList<string> Capabilities,
    IReadOnlyList<DockSection> Sections,
    IReadOnlyList<DockLink> Links,
    DockSearchSpec Search,
    DockPairingSpec Pairing);

/// <summary>
/// <c>/.well-known/dock-app.json</c> and the icon it names, <c>/dock/icon.svg</c>. Both are anonymous and the same for
/// everyone; the manifest carries only the release version, no build details.
/// </summary>
internal static class DockEndpoints
{
    public const string ManifestPath = "/.well-known/dock-app.json";
    public const string IconPath = "/dock/icon.svg";

    /// <summary>
    /// What a docked tab loads (<c>embed.url</c>). A host checks it with no credentials and judges the final answer
    /// after redirects, with or without <c>Sec-Fetch-Dest: iframe</c> (protocol §10.4, revision 1.0.1), so it must be
    /// framable either way. A page like <c>/</c> would send a signed-out check to the sign-in page, which is only
    /// framable as the iframe notice. This answers a signed-in admin with a redirect to <c>/</c> and anyone else
    /// with the signed-out notice, both framable by the paired hosts.
    /// </summary>
    public const string StartPath = "/dock/start";

    private const string HomePath = "/";

    public static readonly DockManifest Manifest = new(
        ManifestVersion: 1,
        SupportedVersions: [1],
        Id: "app.rigging",
        Name: "Rigging",
        Version: RiggingVersion.Current,
        Description: "Connects your self-hosted apps to DNS, certificates, HomePort routes and tabs, and shows what each one is rigged to.",
        Icons: [new DockIcon(IconPath, "any", "image/svg+xml")],
        // Rigging's session cookie is SameSite=Strict, so a host on another site would frame a signed-out page.
        // HostGate: HomePort's own gate serves Rigging, so it may dock it that way too (protocol §13.7).
        Embed: new DockEmbed(StartPath, SameSiteRequired: true, HostGate: "allowed"),
        Capabilities: DockScript.Capabilities,
        // Every page needs an admin, so a host shows none until Rigging sends the live list, which is empty unless the
        // menu is set to move into the host's bar.
        Sections:
        [
            Section("overview", "Overview", "/"),
            Section("apps", "Apps", "/apps"),
            Section("containers", "Containers", "/containers"),
            Section("hosts", "Hosts", "/hosts"),
            Section("dns", "DNS", "/dns"),
            Section("proxy", "Reverse proxy", "/proxy"),
            Section("network", "Network", "/network"),
            Section("settings", "Settings", "/settings"),
        ],
        Links: [new DockLink("status", "/apps", "Apps")],
        Search: new DockSearchSpec(DockSearch.MaxResults, DockSearch.TimeoutMs, Search.RiggingSearch.MinQueryLength),
        // The approval page (protocol §10): opened top-level by the host, answered by a Rigging admin.
        Pairing: new DockPairingSpec(DockPairingNames.PagePath));

    private static readonly byte[] Icon = ReadIcon();

    private static DockSection Section(string id, string label, string path) =>
        new(id, label, path, Requires: "admin", Icon: $"/dock/sections/{id}.svg");

    // The side menu's own icon for the section, as a file a host can show in its bar. A mid-grey reads on light and dark.
    private static string SectionSvg(string path)
    {
        var icon = Components.Layout.Nav.Main.FirstOrDefault(e => e.Href == path)?.Icon ?? MudBlazor.Icons.Material.Outlined.Settings;
        return $"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24" fill="#7b879a">{icon}</svg>""";
    }

    public static void MapDock(this IEndpointRouteBuilder app)
    {
        app.MapGet(ManifestPath, (HttpContext http) =>
            {
                var headers = http.Response.Headers;
                headers.CacheControl = "max-age=300";
                headers.AccessControlAllowOrigin = "*";
                return TypedResults.Json(Manifest, RiggingJson.Options, "application/json; charset=utf-8");
            })
            .AllowAnonymous()
            .ExcludeFromDescription();

        app.MapGet(IconPath, (HttpContext http) =>
            {
                AssetHeaders(http);
                return TypedResults.Bytes(Icon, "image/svg+xml");
            })
            .AllowAnonymous()
            .ExcludeFromDescription();

        foreach (var section in Manifest.Sections)
        {
            var svg = SectionSvg(section.Path);
            app.MapGet(section.Icon!, (HttpContext http) =>
                {
                    AssetHeaders(http);
                    return TypedResults.Text(svg, "image/svg+xml");
                })
                .AllowAnonymous()
                .ExcludeFromDescription();
        }

        app.MapGet(StartPath, async (HttpContext http) =>
            {
                var session = await http.AuthenticateAsync(AdminSessionHandler.SchemeName);
                if (session.Succeeded)
                {
                    http.Response.Headers.CacheControl = "no-store";
                    return Results.Redirect(HomePath);
                }

                await FramedSignIn.WriteNoticeAsync(http, HomePath);
                return Results.Empty;
            })
            .AllowAnonymous()
            .ExcludeFromDescription();

        app.MapDockScript();
        app.MapDockSearch();
        app.MapDockPairing();
    }

    // Public like the manifest; hosts on the same site may also show it straight from here (protocol §11.3).
    private static void AssetHeaders(HttpContext http)
    {
        var headers = http.Response.Headers;
        headers.CacheControl = "max-age=86400";
        headers.AccessControlAllowOrigin = "*";
        headers["Cross-Origin-Resource-Policy"] = "same-site";
    }

    private static byte[] ReadIcon()
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("Rigging.Web.Dock.icon.svg")
            ?? throw new InvalidOperationException("The Dock icon isn't embedded in the build.");
        using var copy = new MemoryStream();
        stream.CopyTo(copy);
        return copy.ToArray();
    }
}
