using Rigging.Web.Connections;
using Rigging.Web.DnsRecords;
using Rigging.Web.Library;

namespace Rigging.Web.Engine;

/// <summary>The services the UI calls to manage hosts' backends: <c>builder.Services.AddEngine()</c> after <c>AddStatus()</c>.</summary>
public static class EngineSetup
{
    public static IServiceCollection AddEngine(this IServiceCollection services)
    {
        services.AddSingleton<ConnectionsService>();
        services.AddSingleton<DnsService>();
        services.AddSingleton<LibraryService>();
        return services;
    }
}
