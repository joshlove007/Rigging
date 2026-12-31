using Rigging.Web.Agents;
using Rigging.Web.Expiry;

namespace Rigging.Web;

/// <summary>The inventory of everything that expires, and its warnings: <c>builder.AddExpiry()</c> in Program.cs.</summary>
public static class ExpirySetup
{
    public static void AddExpiry(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var services = builder.Services;
        services.AddSingleton(sp => TlsProbes.For(sp.GetRequiredService<AgentConnections>()));
        services.AddExpirySource<TlsExpirySource>();
        services.AddExpirySource<RiggingExpirySource>();
        // Before the connections: a secret both list (by the same key) is kept from the store, which says more about it.
        services.AddExpirySource<StoreExpirySource>();
        services.AddExpirySource<ConnectionsExpirySource>();
        services.AddSingleton<ExpiryService>();
        services.AddHostedService(sp => sp.GetRequiredService<ExpiryService>());
    }
}
