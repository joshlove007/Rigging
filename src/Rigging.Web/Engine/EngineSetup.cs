using Rigging.Web.Apps;
using Rigging.Web.Connections;
using Rigging.Web.DnsRecords;
using Rigging.Web.Library;
using Rigging.Web.Network;
using Rigging.Web.Wiring;

namespace Rigging.Web.Engine;

/// <summary>The services the UI calls to manage hosts' backends: <c>builder.Services.AddEngine()</c> after <c>AddStatus()</c>.</summary>
public static class EngineSetup
{
    public static IServiceCollection AddEngine(this IServiceCollection services)
    {
        services.AddSingleton<ConnectionsService>();
        services.AddSingleton<AzureSetupService>();
        services.AddSingleton<RecoveryKeys>();
        services.AddSingleton<ReverseProxies.RoutesService>();
        services.AddSingleton<DnsService>();
        services.AddSingleton<DuckDnsSetup>();
        services.AddSingleton<NetworkService>();
        services.AddSingleton<DnsRecords.DynamicDnsWatcher>();
        services.AddHostedService(sp => sp.GetRequiredService<DnsRecords.DynamicDnsWatcher>());
        services.AddSingleton(Contracts.DirectoryRecipe.Current);
        services.AddSingleton<LibraryService>();
        services.AddSingleton<TunnelService>();
        services.AddSingleton<BackupCoverage>();
        services.AddHostedService(sp => sp.GetRequiredService<BackupCoverage>());
        services.AddSingleton<AppsService>();
        services.AddSingleton<StacksService>();
        services.AddSingleton<Vpn.VpnActions>();
        services.AddSingleton<Disk.DiskActions>();
        services.AddSingleton<Recovery.RecoveryExportService>();
        services.AddSingleton<WirePipeline>();
        services.AddSingleton<Drift.DriftWatcher>();
        services.AddHostedService(sp => sp.GetRequiredService<Drift.DriftWatcher>());
        services.AddHttpClient(WirePipeline.VerifyClient, client => client.Timeout = TimeSpan.FromSeconds(10))
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false });
        return services;
    }
}
