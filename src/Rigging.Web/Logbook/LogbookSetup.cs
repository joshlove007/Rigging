using Microsoft.Extensions.DependencyInjection.Extensions;
using Rigging.Web.Data;
using Rigging.Web.HomePort;
using Rigging.Web.Logbook;

namespace Rigging.Web;

/// <summary>Sending events to HomePort's Logbook: <c>builder.AddLogbook()</c> in Program.cs.</summary>
internal static class LogbookSetup
{
    public static void AddLogbook(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var services = builder.Services;
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(LogbookTiming.Default);
        // No redirects or cookies, and no request logging: the token only goes where it was saved for.
        services.AddHttpClient(LogbookClient.HttpName, client => client.Timeout = LogbookClient.Timeout)
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, Proxy = TlsOnlyProxy.System })
            .RemoveAllLoggers();
        services.AddSingleton<LogbookClient>();
        services.AddSingleton(sp => LogbookKeys.ForDataPath(
            DataSetup.DataPath(sp.GetRequiredService<IConfiguration>(), sp.GetRequiredService<IHostEnvironment>())));
        services.AddSingleton<ILogbookProducer, LogbookAuditEvents>();
        services.AddSingleton<LogbookService>();
        services.AddHostedService(sp =>
        {
            var service = sp.GetRequiredService<LogbookService>();
            service.Use(sp.GetServices<ILogbookProducer>());
            return service;
        });
    }
}
