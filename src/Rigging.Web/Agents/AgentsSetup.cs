using System.Threading.RateLimiting;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Hosting;

namespace Rigging.Web;

/// <summary>Pairing and the agent channel: <c>builder.AddAgents()</c> and <c>app.MapAgents()</c> in Program.cs.</summary>
public static class AgentsSetup
{
    internal const string PairPolicy = "agent-pair";
    internal const string ConnectPolicy = "agent-connect";

    public static void AddAgents(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        // No default from Rigging:PublicUrl here: PairingCodes falls back to the public address in effect, which may be
        // the one saved on Settings › Address and framing.
        builder.Services.AddOptions<AgentOptions>().Bind(builder.Configuration.GetSection("Rigging:Agents"));
        builder.Services.AddSingleton<OfflineAfter>();
        builder.Services.AddSingleton<AgentTiming>();
        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.AddSingleton<ControlPlaneKey>();
        builder.Services.AddSingleton<HostChanges>();
        builder.Services.AddSingleton<AgentConnections>();
        builder.Services.AddSingleton<HostLocks>();
        builder.Services.AddSingleton<PairingCodes>();
        builder.Services.AddSingleton<Hosts>();
        builder.Services.AddSingleton<Health.HealthWatch>();
        builder.Services.AddSingleton<Vpn.VpnWatch>();
        builder.Services.AddSingleton<InventoryRefresh>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<InventoryRefresh>());

        builder.Services.AddRateLimiter(limiter =>
        {
            limiter.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            limiter.AddPolicy(PairPolicy, http => PerAddress(http, o => o.PairPermitsPerMinute));
            limiter.AddPolicy(ConnectPolicy, http => PerAddress(http, o => o.ConnectPermitsPerMinute));
        });
    }

    public static void MapAgents(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        app.UseTrustedProxies();
        app.UseWebSockets();
        app.UseRateLimiter();
        // No admin session here: pairing is proven by the one-time code, the socket by the agent's pinned key.
        app.MapPost(ChannelPaths.Pair, PairEndpoint.HandleAsync).RequireRateLimiting(PairPolicy).AllowAnonymous();
        app.Map(ChannelPaths.Socket, AgentSocketEndpoint.HandleAsync).RequireRateLimiting(ConnectPolicy).AllowAnonymous();
    }

    private static RateLimitPartition<string> PerAddress(HttpContext http, Func<AgentOptions, int> permits)
    {
        var limit = permits(http.RequestServices.GetRequiredService<IOptions<AgentOptions>>().Value);
        return RateLimitPartition.GetFixedWindowLimiter(
            ClientAddress.Key(http.Connection.RemoteIpAddress),
            _ => new FixedWindowRateLimiterOptions { PermitLimit = limit, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 });
    }
}
