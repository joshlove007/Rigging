using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.HttpOverrides;
using MudBlazor.Services;
using Rigging.Web.Auth;
using Rigging.Web.Components;
using Rigging.Web.Hosting;

namespace Rigging.Web;

/// <summary>
/// The web UI and its sign-in. Every page and endpoint needs a signed-in admin unless it says
/// <c>.AllowAnonymous()</c> (endpoints) or <c>[AllowAnonymous]</c> (components); <c>/healthz</c>, the sign-in pages and
/// static files do.
/// </summary>
internal static class WebSetup
{
    public static void AddRiggingWeb(this WebApplicationBuilder builder)
    {
        var services = builder.Services;
        services.AddRazorComponents().AddInteractiveServerComponents();
        services.AddMudServices(mud =>
        {
            mud.SnackbarConfiguration.PositionClass = MudBlazor.Defaults.Classes.Position.BottomCenter;
            mud.SnackbarConfiguration.VisibleStateDuration = 4000;
            mud.SnackbarConfiguration.PreventDuplicates = true;
        });

        services.AddAuthentication(AdminSessionHandler.SchemeName)
            .AddScheme<AuthenticationSchemeOptions, AdminSessionHandler>(AdminSessionHandler.SchemeName, null);
        services.AddAuthorization(options =>
        {
            var admin = new AuthorizationPolicyBuilder(AdminSessionHandler.SchemeName).RequireAuthenticatedUser().Build();
            options.DefaultPolicy = admin;
            options.FallbackPolicy = admin;
        });
        services.AddCascadingAuthenticationState();
        services.AddScoped<AuthenticationStateProvider, SessionRevalidation>();
        // SecurityHeaders sends frame-ancestors (and X-Frame-Options where framing is off) itself.
        services.AddAntiforgery(options => options.SuppressXFrameOptionsHeader = true);

        services.AddSingleton<SignInThrottle>();
        services.AddScoped<SignInFlow>();
        services.AddSingleton<PublicUrl>();
        services.Configure<ForwardedHeadersOptions>(options => TrustedProxies.Configure(options, builder.Configuration));
    }

    public static void UseRiggingWeb(this WebApplication app)
    {
        // Read the settings now, so a mistake in them stops the start instead of the first request.
        _ = app.Services.GetRequiredService<PublicUrl>();
        var frameAncestors = SecurityHeaders.FrameAncestors(app.Configuration);
        if (TrustedProxies.Entries(app.Configuration).Length > 0)
        {
            app.UseForwardedHeaders();
        }

        app.UseSecurityHeaders(frameAncestors);
        app.UseRelativeRedirects();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseAntiforgery();

        app.MapStaticAssets().AllowAnonymous();
        app.MapRazorComponents<App>()
            // frame-ancestors comes from SecurityHeaders; Blazor's own 'self' would block HomePort's frame.
            .AddInteractiveServerRenderMode(options => options.ContentSecurityFrameAncestorsPolicy = null);
        app.MapSignOut();
    }
}
