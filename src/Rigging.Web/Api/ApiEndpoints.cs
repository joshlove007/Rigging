using Microsoft.AspNetCore.Http.HttpResults;
using Rigging.Contracts;
using Rigging.Web.Status;

namespace Rigging.Web.Api;

/// <summary>
/// The read-only REST API, <c>/api/v1</c> (design §10). JSON with <see cref="RiggingJson.Options"/>, RFC 9457 problems
/// with a stable <c>code</c>, lists as <c>{ items, next }</c> with <c>?limit=</c> (1-500, default 100) and
/// <c>?cursor=</c>. Only GET: anything else answers 405.
/// </summary>
internal static class ApiEndpoints
{
    public static void MapApiV1(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api/v1")
            .RequireAuthorization(ApiAuth.ReadPolicy)
            .RequireRateLimiting(ApiAuth.RateLimitPolicy)
            .WithTags("Rigging");

        api.MapGet("/hosts", async (string? limit, string? cursor, ApiReads reads, CancellationToken ct) =>
                Answer(await reads.HostsAsync(limit, cursor, ct)))
            .WithName("hosts.list").WithSummary("Paired hosts, with whether each is connected and its last facts")
            .Produces<Page<HostView>>();

        api.MapGet("/hosts/{id}", async (string id, ApiReads reads, CancellationToken ct) =>
                Answer(await reads.HostAsync(id, ct)))
            .WithName("hosts.get").WithSummary("One paired host").Produces<HostView>();

        api.MapGet("/hosts/{id}/inventory", async (string id, ApiReads reads, CancellationToken ct) =>
                Answer(await reads.InventoryAsync(id, ct)))
            .WithName("hosts.inventory").WithSummary("The host's last stored inventory snapshot (redacted by the agent)")
            .Produces<InventoryView>();

        api.MapGet("/apps", async (string? limit, string? cursor, ApiReads reads, CancellationToken ct) =>
                Answer(await reads.AppsAsync(limit, cursor, ct)))
            .WithName("apps.list").WithSummary("Every app's rigged status (design §6.2)").Produces<Page<AppStatus>>();

        api.MapGet("/apps/{hostId}/{appId}", async (string hostId, string appId, ApiReads reads, CancellationToken ct) =>
                Answer(await reads.AppAsync(hostId, appId, ct)))
            .WithName("apps.get").WithSummary("One app's rigged status").Produces<AppStatus>();

        api.MapGet("/audit", async (string? since, string? limit, string? cursor, ApiReads reads, CancellationToken ct) =>
                Answer(await reads.AuditAsync(since, limit, cursor, ct)))
            .WithName("audit.list").WithSummary("The audit trail, newest first; since takes a time or a duration like 1h")
            .Produces<Page<AuditView>>();

        // Anything else under /api: 405 for other methods (the API is read-only), 404 for unknown paths.
        app.MapFallback("/api/{**path}", (HttpContext http) =>
            {
                if (HttpMethods.IsGet(http.Request.Method))
                {
                    return ApiProblems.Result(ApiError.NotFound);
                }

                http.Response.Headers.Allow = "GET";
                return ApiProblems.Result(ApiError.ReadOnly);
            })
            .RequireAuthorization(ApiAuth.ReadPolicy)
            .ExcludeFromDescription();
    }

    private static Results<JsonHttpResult<T>, ProblemHttpResult> Answer<T>(ApiResult<T> result) =>
        result.Error is { } error ? ApiProblems.Result(error) : TypedResults.Json(result.Value, RiggingJson.Options);
}
