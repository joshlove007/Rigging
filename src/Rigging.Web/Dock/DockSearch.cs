using Rigging.Web.Data;
using Rigging.Web.Search;
using Rigging.Web.Settings;

namespace Rigging.Web.Dock;

/// <summary>What dock.js sends for a <c>dock:search</c>. The query travels in the body, so it's never in a URL or a log.</summary>
public sealed record DockSearchRequest(string? Query);

/// <summary>What dock.js turns into <c>dock:results</c>, after its own checks (protocol §8.2).</summary>
public sealed record DockSearchResponse(IReadOnlyList<SearchResult> Items);

/// <summary>
/// <c>POST /dock/search</c>, for dock.js only: it searches as the admin signed in to this browser (the fallback policy
/// requires the session), within what Settings > Portals lets HomePort's search cover. Same-origin only: a JSON body
/// needs a CORS preflight from anywhere else, which Rigging never answers, and a browser that says the request came
/// from another site is refused. Read only, so it changes nothing; the query is neither logged nor stored.
/// </summary>
internal static class DockSearch
{
    public const string Path = "/dock/search";

    /// <summary>The same search for Rigging's own Ctrl+K palette (js/palette.js): always everything, as the admin sees it.</summary>
    public const string PalettePath = "/palette/search";

    /// <summary>The manifest's <c>search</c> (protocol §11.2). dock.js replies within <see cref="ReplyMs"/>.</summary>
    public const int MaxResults = 15;
    public const int TimeoutMs = 800;
    public const int ReplyMs = 700;

    public static void MapDockSearch(this IEndpointRouteBuilder app)
    {
        Map(app, Path, (db, ct) => DockSettings.SearchCoverageAsync(db, ct));
        Map(app, PalettePath, (_, _) => Task.FromResult(SearchCoverage.Everything));
    }

    private static void Map(IEndpointRouteBuilder app, string path, Func<RiggingDb, CancellationToken, Task<SearchCoverage>> coverageOf) =>
        app.MapPost(path, async (HttpContext http, DockSearchRequest request, RiggingDb db, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store";
                var site = http.Request.Headers["Sec-Fetch-Site"].ToString();
                if (site.Length > 0 && !string.Equals(site, "same-origin", StringComparison.OrdinalIgnoreCase))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                if (request.Query is null || request.Query.Length > RiggingSearch.MaxQueryLength)
                {
                    return Results.BadRequest();
                }

                var coverage = await coverageOf(db, ct);
                var items = await RiggingSearch.SearchAsync(db, request.Query, coverage, MaxResults, ct);
                return Results.Json(new DockSearchResponse(items), Rigging.Contracts.RiggingJson.Options);
            })
            .DisableAntiforgery()
            .ExcludeFromDescription();
}
