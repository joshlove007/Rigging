using System.Diagnostics;
using System.Text.Json;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;

namespace Rigging.Web.Api;

/// <summary>
/// A refusal with a stable <see cref="Code"/> for programs and a <see cref="Title"/> for people. Titles are fixed
/// sentences: nothing the caller sent is ever echoed back.
/// </summary>
internal sealed record ApiError(int Status, string Code, string Title)
{
    public static readonly ApiError AuthRequired = new(401, "auth.required", "Send an API token as 'Authorization: Bearer rg_...'.");
    public static readonly ApiError NotAToken = new(401, "auth.token-refused", "That isn't a Rigging API token. Make one in Rigging under API tokens and send it as 'Authorization: Bearer rg_...'.");
    public static readonly ApiError TokenRefused = new(401, "auth.token-refused", "The API token was refused: it's unknown, expired or revoked, its admin is disabled, or it isn't allowed from this address.");
    public static readonly ApiError Throttled = new(429, "auth.throttled", "Too many refused tokens from this address. Try again in 15 minutes.");
    public static readonly ApiError Scope = new(403, "auth.scope", "This token's scopes don't allow this call.");
    public static readonly ApiError NotFound = new(404, "api.not-found", "There's nothing at this path. GET /openapi/v1.json lists the API.");
    public static readonly ApiError ReadOnly = new(405, "api.read-only", "The API is read-only in this version: only GET is allowed.");
    public static readonly ApiError BadCursor = new(400, "api.bad-cursor", "The cursor isn't one this list gave out. Start again without it.");
    public static readonly ApiError BadLimit = new(400, "api.bad-limit", "limit must be a whole number from 1 to 500.");
    public static readonly ApiError BadSince = new(400, "audit.bad-since", "since must be a time like 2026-12-22T08:00:00Z or a duration like 30m, 1h or 7d.");
    public static readonly ApiError HostNotFound = new(404, "host.not-found", "There's no paired host with that id.");
    public static readonly ApiError InventoryNotFound = new(404, "inventory.not-found", "That host hasn't reported an inventory yet.");
    public static readonly ApiError AppNotFound = new(404, "app.not-found", "There's no app with that id on that host.");
    public static readonly ApiError OriginRefused = new(403, "mcp.origin", "Requests from a web page on another origin aren't accepted here.");
}

/// <summary>RFC 9457 problem details for <see cref="ApiError"/>s, through <c>AddProblemDetails</c> so each carries a trace id.</summary>
internal static class ApiProblems
{
    public const string TypeBase = "https://github.com/joshlove007/Rigging/blob/main/docs/api.md#";

    public static ProblemHttpResult Result(ApiError error) =>
        TypedResults.Problem(statusCode: error.Status, title: error.Title, type: TypeBase + error.Code,
            extensions: new Dictionary<string, object?> { ["code"] = error.Code });

    /// <summary>
    /// Writes the problem straight to the response, for middleware and authentication handlers. It's always
    /// <c>application/problem+json</c>, also when the client's <c>Accept</c> leaves JSON out (an MCP client asks for
    /// <c>text/event-stream</c>), so a refusal never turns into a 500.
    /// </summary>
    public static async Task WriteAsync(HttpContext http, ApiError error)
    {
        if (http.Response.HasStarted)
        {
            return;
        }

        http.Response.StatusCode = error.Status;
        var problem = new ProblemDetails
        {
            Status = error.Status,
            Title = error.Title,
            Type = TypeBase + error.Code,
            Extensions = { ["code"] = error.Code },
        };
        var problems = http.RequestServices.GetRequiredService<IProblemDetailsService>();
        if (await problems.TryWriteAsync(new ProblemDetailsContext { HttpContext = http, ProblemDetails = problem }))
        {
            return;
        }

        // No writer accepted the request's Accept header; write the same body the default writer would.
        problem.Extensions["traceId"] = Activity.Current?.Id ?? http.TraceIdentifier;
        await http.Response.WriteAsJsonAsync(problem, FallbackJson, "application/problem+json", http.RequestAborted);
    }

    private static readonly JsonSerializerOptions FallbackJson = new(JsonSerializerDefaults.Web);
}