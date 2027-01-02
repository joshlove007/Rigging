using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using MudBlazor.Services;
using Rigging.Web.Auth;
using Rigging.Web.Auth.Ldap;
using Profiles = Rigging.Web.Auth.Profiles;
using Rigging.Web.Components;
using Rigging.Web.Hosting;

namespace Rigging.Web;

/// <summary>
/// The web UI and its sign-in. Every page and endpoint needs a signed-in admin unless it says
/// <c>.AllowAnonymous()</c> (endpoints) or <c>[AllowAnonymous]</c> (components); <c>/healthz</c>, the sign-in pages and
/// static files do.
/// </summary>
internal static partial class WebSetup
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
        services.AddScoped<Components.Parts.ConfirmDialogs>();
        services.AddScoped<Components.Parts.IConfirmGate, Components.Parts.DialogConfirmGate>();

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

        services.AddHttpContextAccessor();
        services.AddScoped<CircuitClient>();
        services.AddScoped<CircuitHandler, CircuitClientHandler>();
        services.AddScoped<Framing.FramedSubmits>();
        services.AddScoped<CircuitHandler, Framing.FramedSubmitCircuitHandler>();
        services.AddSingleton<Framing.FramedPostTokens>();

        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(sp => SignInSettings.Read(sp.GetRequiredService<IConfiguration>(), deferProviderErrors: true));
        services.AddSingleton<SignInThrottle>();
        // "Confirm it's you": the setting is kept in the database, with a copy beside it so a restore can't weaken it.
        services.AddSingleton(sp => new StepUp(
            sp.GetRequiredService<IServiceScopeFactory>(), sp.GetRequiredService<IDataProtectionProvider>(),
            sp.GetRequiredService<SignInThrottle>(), sp.GetRequiredService<SignInSettings>(), sp.GetRequiredService<TimeProvider>(),
            Path.Combine(
                Data.DataSetup.DataPath(sp.GetRequiredService<IConfiguration>(), sp.GetRequiredService<IHostEnvironment>()),
                "confirm-its-you.json")));
        services.AddSingleton<IConfirmCheck>(sp => sp.GetRequiredService<StepUp>());
        services.AddSingleton<LocalSignInStore>();
        services.AddSingleton(sp => new SignInPageStore(
            sp.GetRequiredService<IServiceScopeFactory>(),
            Data.DataSetup.DataPath(sp.GetRequiredService<IConfiguration>(), sp.GetRequiredService<IHostEnvironment>()),
            sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<PasswordRecovery>();
        services.AddSingleton<ProviderSessionStash>();
        services.AddScoped<SignInFlow>();
        services.AddScoped<ExternalSignIn>();
        services.AddSingleton(sp => new Profiles.AvatarFiles(
            Data.DataSetup.DataPath(sp.GetRequiredService<IConfiguration>(), sp.GetRequiredService<IHostEnvironment>())));
        services.AddHttpClient<Profiles.AvatarHttp>(client => client.Timeout = Profiles.AvatarHttp.Timeout)
            .ConfigurePrimaryHttpMessageHandler(Profiles.AvatarHttp.CreateHandler);
        services.AddSingleton<Profiles.ProfileSync>();
        services.AddSingleton(sp => LdapCertificateAuthority.ForDataPath(
            Data.DataSetup.DataPath(sp.GetRequiredService<IConfiguration>(), sp.GetRequiredService<IHostEnvironment>())));
        services.TryAddSingleton(sp => new LdapGateway(sp.GetRequiredService<LdapCertificateAuthority>()));
        services.AddSingleton<LdapFailures>();
        services.AddScoped<DirectorySignIn>();
        services.AddRiggingOidc();
        services.AddSingleton<PublicUrl>();
        services.TryAddSingleton<ISecurityAlerts, NoSecurityAlerts>();
        services.AddSingleton(sp => new HostingSettings(
            sp.GetRequiredService<IServiceScopeFactory>(), sp.GetRequiredService<IConfiguration>(), sp.GetRequiredService<PublicUrl>(),
            sp.GetRequiredService<IConfirmCheck>(), sp.GetRequiredService<ISecurityAlerts>(), sp.GetRequiredService<SignInSettings>(),
            sp.GetRequiredService<ILogger<HostingSettings>>()));
    }

    /// <summary>The addresses, frame ancestors, trusted proxies and agent timing saved in Rigging (needs the database migrated).</summary>
    public static async Task LoadHostingSettingsAsync(this WebApplication app)
    {
        await app.Services.GetRequiredService<HostingSettings>().LoadAsync(app.Lifetime.ApplicationStopping);
        await app.Services.GetRequiredService<StepUp>().KeepStrongerAsync(app.Lifetime.ApplicationStopping);
        await app.Services.GetRequiredService<Agents.AgentTiming>().LoadAsync(app.Lifetime.ApplicationStopping);
        await app.Services.GetRequiredService<Apps.StacksService>().SettleOpenChangesAsync(app.Lifetime.ApplicationStopping);
    }

    /// <summary>The providers from the database, imported from the settings the first time (needs the database migrated).</summary>
    public static async Task LoadSignInProvidersAsync(this WebApplication app)
    {
        await app.Services.GetRequiredService<SignInProviderStore>().LoadAsync(app.Lifetime.ApplicationStopping);
        await app.Services.GetRequiredService<LocalSignInStore>().LoadAsync(app.Lifetime.ApplicationStopping);
        await app.Services.GetRequiredService<SignInPageStore>().LoadAsync(app.Lifetime.ApplicationStopping);
    }

    /// <summary>The public certificate of a provider that signs in with one, to upload to it. Signed-in admins only.</summary>
    public static void MapSignInCertificate(this IEndpointRouteBuilder app) =>
        app.MapGet("/settings/sign-in/{id}/certificate.cer", (string id, SignInSettings settings, SignInProviderStore store) =>
        {
            using var certificate = settings.Provider(id) is { UsesCertificate: true } provider ? store.Certificate(provider) : null;
            return certificate is null
                ? Results.NotFound()
                : Results.File(EntraCertificate.PublicCertificate(certificate), "application/pkix-cert", $"rigging-{id}.cer");
        });

    public static void UseRiggingWeb(this WebApplication app)
    {
        // Read the settings now, so a mistake in them stops the start instead of the first request.
        var publicUrl = app.Services.GetRequiredService<PublicUrl>();
        var signIn = app.Services.GetRequiredService<SignInSettings>();
        // A provider sends people back to the public address. Without one Rigging still starts, so a bad value can't
        // keep it down: the providers stay off until an address is set, and the local account signs in meanwhile.
        if (!publicUrl.IsConfigured && signIn.Providers.Values.Where(p => p.Enabled).Select(p => p.Id).ToList() is { Count: > 0 } on)
        {
            LogProvidersOff(app.Logger, string.Join(", ", on), PublicUrl.Setting);
            signIn.UseProviders(signIn.Providers.ToDictionary(p => p.Key, p => p.Value with { Enabled = false }));
        }

        var hosting = app.Services.GetRequiredService<HostingSettings>();
        app.UseTrustedProxies();

        app.UseSecurityHeaders(() => hosting.FrameAncestors, () => hosting.FullAppAncestors);
        app.UseFramedSignInNotice(() => hosting.FrameAncestors);
        app.UseRelativeRedirects();
        app.UseNotFoundPage();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseAntiforgery();

        app.MapStaticAssets().AllowAnonymous();
        app.MapRazorComponents<App>()
            // frame-ancestors comes from SecurityHeaders; Blazor's own 'self' would block HomePort's frame.
            .AddInteractiveServerRenderMode(options => options.ContentSecurityFrameAncestorsPolicy = null);
        app.MapSignOut();
        app.MapRiggingOidc();
        app.MapSignInCertificate();
        app.MapAvatars();
        // The page was /wire before the suite settled on "rig" (OwnWaters docs/glossary.md); old links still work.
        app.MapGet("/wire", (HttpContext http) => Results.Redirect("/rig" + http.Request.QueryString.Value, permanent: true))
            .ExcludeFromDescription();
        app.MapGet(SignInPageStore.BackgroundPath + "{file}", (string file, SignInPageStore page, HttpContext http) =>
        {
            if (page.Find(file) is not { } found)
            {
                return Results.NotFound();
            }

            http.Response.Headers.CacheControl = "public, max-age=31536000, immutable";
            return Results.File(found.Path, found.ContentType);
        }).AllowAnonymous();
    }

    /// <summary>Profile pictures, for signed-in admins only (the fallback policy). A picture's name never gets other bytes.</summary>
    private static void MapAvatars(this IEndpointRouteBuilder app) =>
        app.MapGet("/avatars/{file}", (string file, Profiles.AvatarFiles files, HttpContext http) =>
        {
            if (files.Find(file) is not { } found)
            {
                return Results.NotFound();
            }

            http.Response.Headers.CacheControl = "private, max-age=31536000, immutable";
            return Results.File(found.Path, found.ContentType);
        });

    [LoggerMessage(Level = LogLevel.Critical, Message = "Sign-in providers {Providers} are on, but Rigging has no public address ({Setting}, or Settings > Address and framing), and a provider sends people back to it. They're off until an address is set; sign in with a local account meanwhile.")]
    private static partial void LogProvidersOff(ILogger logger, string providers, string setting);
}
