using Microsoft.Extensions.DependencyInjection.Extensions;
using Rigging.Web.Alerts;

namespace Rigging.Web;

/// <summary>Standalone alerts (email, webhook, ntfy): <c>builder.AddAlerts()</c> in Program.cs.</summary>
public static class AlertsSetup
{
    public static void AddAlerts(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var services = builder.Services;
        services.TryAddSingleton(AlertNetwork.Default);
        services.TryAddSingleton(AlertRetry.Default);
        foreach (var (name, allowLan) in new[] { (AlertNetwork.Client, false), (AlertNetwork.LanClient, true) })
        {
            services.AddHttpClient(name, client => client.Timeout = AlertNetwork.Timeout)
                .ConfigurePrimaryHttpMessageHandler(sp => sp.GetRequiredService<AlertNetwork>().CreateHandler(allowLan))
                // The default request logs print the whole address, and a webhook's path can hold its token.
                .RemoveAllLoggers();
        }

        services.AddSingleton<AlertSettingsStore>();
        services.AddSingleton<AlertChannels>();
        services.AddSingleton<AlertOutbox>();
        services.AddSingleton<AlertSender>();
        services.AddHostedService(sp => sp.GetRequiredService<AlertSender>());
        services.AddSingleton<AlertWatcher>();
        services.AddHostedService(sp => sp.GetRequiredService<AlertWatcher>());
        services.AddSingleton<AlertsAdmin>();
        services.AddSingleton<AgentAlertsAdmin>();
    }
}
