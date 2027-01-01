using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Rigging.Web.HomePort;

public static class HomePortSetup
{
    /// <summary>
    /// Registers <see cref="HomePortClient"/> as a typed HttpClient: no redirects, a 5 second timeout, and none of the
    /// factory's request logging (Rigging never logs HomePort's URLs with tokens or its answers).
    /// </summary>
    public static IServiceCollection AddHomePortClient(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);
        services.AddHttpClient<HomePortClient>(client => client.Timeout = HomePortClient.DefaultTimeout)
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, Proxy = TlsOnlyProxy.System })
            .RemoveAllLoggers();
        return services;
    }
}
