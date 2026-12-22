using System.Reflection;
using Rigging.Contracts;
using Rigging.Web.Api;

namespace Rigging.Web.Dock;

public sealed record DockIcon(string Src, string Sizes, string Type);

public sealed record DockEmbed(string Url, bool SameSiteRequired);

public sealed record DockSection(string Id, string Label, string Path, string? Requires = null);

public sealed record DockLink(string Rel, string Path, string? Label = null);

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
    IReadOnlyList<DockLink> Links);

/// <summary>
/// <c>/.well-known/dock-app.json</c> and the icon it names, <c>/dock/icon.svg</c>. Both are anonymous and the same for
/// everyone; the manifest carries only the release version, no build details.
/// </summary>
internal static class DockEndpoints
{
    public const string ManifestPath = "/.well-known/dock-app.json";
    public const string IconPath = "/dock/icon.svg";

    public static readonly DockManifest Manifest = new(
        ManifestVersion: 1,
        SupportedVersions: [1],
        Id: "app.rigging",
        Name: "Rigging",
        Version: RiggingVersion.Current,
        Description: "Wires your self-hosted apps into DNS, certificates, HomePort routes and tabs, and shows what each one is wired to.",
        Icons: [new DockIcon(IconPath, "any", "image/svg+xml")],
        // Rigging's session cookie is SameSite=Strict, so a host on another site would frame a signed-out page.
        Embed: new DockEmbed("/apps", SameSiteRequired: true),
        Capabilities: DockScript.Capabilities,
        Sections:
        [
            new DockSection("apps", "Apps", "/apps"),
            new DockSection("hosts", "Hosts", "/hosts"),
            new DockSection("settings", "Settings", "/settings", Requires: "admin"),
            new DockSection("audit", "Audit", "/audit", Requires: "admin"),
        ],
        Links: [new DockLink("status", "/apps", "Apps")]);

    private static readonly byte[] Icon = ReadIcon();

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
                var headers = http.Response.Headers;
                headers.CacheControl = "max-age=86400";
                // Hosts on the same site may show it straight from here (protocol §11.3).
                headers["Cross-Origin-Resource-Policy"] = "same-site";
                return TypedResults.Bytes(Icon, "image/svg+xml");
            })
            .AllowAnonymous()
            .ExcludeFromDescription();

        app.MapDockScript();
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
