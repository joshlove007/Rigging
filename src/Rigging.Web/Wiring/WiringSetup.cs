namespace Rigging.Web.Wiring;

public static class WiringSetup
{
    /// <summary>Registers <see cref="WiringService"/>, set up like the HomePort client: no redirects and no request logging.</summary>
    public static IServiceCollection AddWiring(this IServiceCollection services)
    {
        services.AddHttpClient<WiringService>(client =>
            {
                client.Timeout = TimeSpan.FromSeconds(15);
                client.MaxResponseContentBufferSize = 1024 * 1024;
            })
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
            .RemoveAllLoggers();
        return services;
    }
}
