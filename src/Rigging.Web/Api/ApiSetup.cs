using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Rigging.Web.Api;
using Rigging.Web.Auth;
using Rigging.Web.Dock;
using Rigging.Web.Hosting;
using Rigging.Web.Mcp;
using Rigging.Web.Status;

namespace Rigging.Web;

/// <summary>Names shared by the API's authentication, authorization and rate limits.</summary>
internal static class ApiAuth
{
    /// <summary>An admin session, or a token with <c>read</c>: <c>/api/v1</c> and <c>/openapi</c>.</summary>
    public const string ReadPolicy = "api-read";

    /// <summary>A token with <c>read</c>, never a session cookie: <c>/mcp</c>.</summary>
    public const string McpPolicy = "mcp-read";

    public const string RateLimitPolicy = "api-read";
    public const int ReadsPerMinute = 300;

    public const string ScopeClaim = "rigging:scope";
    public const string TokenIdClaim = "rigging:token";
    public const string TokenNameClaim = "rigging:token-name";

    /// <summary>The only paths a bearer token is looked at on.</summary>
    public static readonly string[] Paths = ["/api", "/mcp", "/openapi"];

    public static bool IsApiPath(PathString path) =>
        Paths.Any(p => path.StartsWithSegments(p, StringComparison.OrdinalIgnoreCase));

    public static bool CanRead(ClaimsPrincipal user) =>
        user.Identities.Any(i => i.IsAuthenticated && i.AuthenticationType == AdminSessionHandler.SchemeName) ||
        user.HasClaim(ScopeClaim, ApiTokens.ReadScope);
}

/// <summary>
/// The API, MCP and Dock: <c>builder.AddRiggingApi()</c> and <c>app.MapRiggingApi()</c> in Program.cs. Map it after
/// <c>MapAgents()</c>, which adds the rate limiter middleware these endpoints use.
/// </summary>
public static class ApiSetup
{
    public static void AddRiggingApi(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var services = builder.Services;
        services.TryAddSingleton(TimeProvider.System);
        services.AddProblemDetails();
        services.AddSingleton<ApiTokenThrottle>();
        services.AddScoped<ApiReads>();

        services.AddAuthentication()
            .AddScheme<AuthenticationSchemeOptions, ApiTokenHandler>(ApiTokenHandler.SchemeName, null);
        services.AddAuthorization(options =>
        {
            // The session comes first: its challenge sets 401, then the token's writes the problem body.
            options.AddPolicy(ApiAuth.ReadPolicy, policy => policy
                .AddAuthenticationSchemes(AdminSessionHandler.SchemeName, ApiTokenHandler.SchemeName)
                .RequireAuthenticatedUser()
                .RequireAssertion(context => ApiAuth.CanRead(context.User)));
            options.AddPolicy(ApiAuth.McpPolicy, policy => policy
                .AddAuthenticationSchemes(ApiTokenHandler.SchemeName)
                .RequireAuthenticatedUser()
                .RequireClaim(ApiAuth.ScopeClaim, ApiTokens.ReadScope));
        });

        services.AddRateLimiter(limiter => limiter.AddPolicy(ApiAuth.RateLimitPolicy, http =>
            RateLimitPartition.GetFixedWindowLimiter(
                http.User.FindFirst(ApiAuth.TokenIdClaim)?.Value is { } tokenId
                    ? "token:" + tokenId
                    : "client:" + ClientAddress.Key(http.Connection.RemoteIpAddress),
                _ => new FixedWindowRateLimiterOptions { PermitLimit = ApiAuth.ReadsPerMinute, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 })));

        services.AddOpenApi("v1", ApiDocument.Configure);
        // The same JSON as RiggingJson.Options, so the OpenAPI document describes what the endpoints send.
        services.ConfigureHttpJsonOptions(json =>
        {
            json.SerializerOptions.DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull;
            json.SerializerOptions.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter(System.Text.Json.JsonNamingPolicy.CamelCase));
        });
        services.AddRiggingMcp();
    }

    public static void MapRiggingApi(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        app.UseMcpOriginCheck();
        app.UseFramedTokensNotice(() => app.Services.GetRequiredService<HostingSettings>().FrameAncestors);
        app.MapApiV1();
        app.MapOpenApi("/openapi/{documentName}.json")
            .RequireAuthorization(ApiAuth.ReadPolicy)
            .RequireRateLimiting(ApiAuth.RateLimitPolicy);
        app.MapRiggingMcp();
        app.MapDock();
    }
}
