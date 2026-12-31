using ModelContextProtocol.Protocol;
using Rigging.Web.Api;
using Rigging.Web.Hosting;

namespace Rigging.Web.Mcp;

/// <summary>MCP at <c>/mcp</c>: stateless Streamable HTTP, a bearer token with <c>read</c>, and an <c>Origin</c> check.</summary>
internal static class McpSetup
{
    public const string Path = "/mcp";

    public static void AddRiggingMcp(this IServiceCollection services)
    {
        services.AddMcpServer(options =>
            {
                options.ServerInfo = new Implementation { Name = "rigging", Title = "Rigging", Version = RiggingVersion.Current };
                options.ServerInstructions =
                    "Rigging connects self-hosted apps to DNS, certificates, HomePort routes and tabs. In this version every tool is read-only. " +
                    "Call rigging_overview first. " + ToolResults.Fence;
            })
            .WithHttpTransport(options => options.Stateless = true)
            .WithTools<RiggingTools>();
    }

    public static void MapRiggingMcp(this WebApplication app) =>
        app.MapMcp(Path)
            .RequireAuthorization(ApiAuth.McpPolicy)
            .RequireRateLimiting(ApiAuth.RateLimitPolicy);

    /// <summary>
    /// Refuses requests to <c>/mcp</c> that a web page on another origin sent (the MCP spec's DNS-rebinding defence).
    /// MCP clients that aren't browsers send no <c>Origin</c>; a page on Rigging's own public URL may.
    /// </summary>
    public static void UseMcpOriginCheck(this WebApplication app)
    {
        var publicUrl = app.Services.GetRequiredService<PublicUrl>();
        app.UseWhen(http => http.Request.Path.StartsWithSegments(Path, StringComparison.OrdinalIgnoreCase), branch => branch.Use(async (http, next) =>
        {
            if (http.Request.Headers.Origin.Count > 0 && !IsOwnOrigin(http.Request.Headers.Origin.ToString(), publicUrl))
            {
                await ApiProblems.WriteAsync(http, ApiError.OriginRefused);
                return;
            }

            await next(http);
        }));
    }

    internal static bool IsOwnOrigin(string origin, PublicUrl publicUrl) =>
        publicUrl.Base is { } own &&
        Uri.TryCreate(origin, UriKind.Absolute, out var uri) &&
        string.Equals(uri.GetLeftPart(UriPartial.Authority), own.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase) &&
        uri.PathAndQuery == "/";
}
