using Microsoft.AspNetCore.Diagnostics;

namespace Rigging.Web.Hosting;

/// <summary>
/// Which requests are a person's browser asking for a page, as opposed to programs (the agent channel, the API, MCP,
/// Blazor's own connection) and static files. Pages get redirects to sign-in and the app's Not Found page; the others get
/// plain status codes.
/// </summary>
internal static class PageRequests
{
    private static readonly string[] ProgramPaths =
        ["/api", "/agent", "/mcp", "/_blazor", "/_framework", "/_content", "/openapi", "/.well-known"];

    public static bool IsPage(HttpRequest request) =>
        (HttpMethods.IsGet(request.Method) || HttpMethods.IsHead(request.Method)) &&
        !ProgramPaths.Any(prefix => request.Path.StartsWithSegments(prefix, StringComparison.OrdinalIgnoreCase)) &&
        // A missing file (/logo.png, /app.css) stays a plain 404.
        !Path.HasExtension(request.Path.Value);

    /// <summary>
    /// Unknown addresses that a signed-in browser asks for show the app's Not Found page (<c>/not-found</c>) with status
    /// 404. Programs and files keep their plain 404. Anonymous visitors never get this far: they're sent to sign-in.
    /// </summary>
    public static IApplicationBuilder UseNotFoundPage(this IApplicationBuilder app)
    {
        app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
        return app.Use(async (context, next) =>
        {
            await next(context);
            // Only a page's 404: not other status codes, and not programs or files.
            if (context.Response.StatusCode != StatusCodes.Status404NotFound || !IsPage(context.Request))
            {
                context.Features.Get<IStatusCodePagesFeature>()?.Enabled = false;
            }
        });    }
}
