using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;

namespace Rigging.Tests.Channel;

/// <summary>The control plane set up for agent tests: a public URL, generous rate limits, and optionally a fake clock.</summary>
internal static class AgentTestHost
{
    public static WebApplicationFactory<Program> Create(RiggingFactory factory, TimeProvider? time = null, int pairPermits = 1000) =>
        factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Rigging:PublicUrl", "https://rigging.example.com");
            builder.UseSetting("Rigging:Agents:PairPermitsPerMinute", pairPermits.ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (time is not null)
            {
                builder.ConfigureTestServices(services => services.AddSingleton(time));
            }
        });

    public static async Task<NewPairingCode> NewCodeAsync(WebApplicationFactory<Program> app, string hostName = "nas")
    {
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        return await scope.ServiceProvider.GetRequiredService<PairingCodes>().CreateAsync(db, 1, hostName, CancellationToken.None);
    }

    public static async Task<T> WithDbAsync<T>(WebApplicationFactory<Program> app, Func<RiggingDb, Task<T>> action)
    {
        await using var scope = app.Services.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<RiggingDb>());
    }

    public static PairRequest NewRequest(string code)
    {
        using var key = SigningKey.Create();
        return new PairRequest(code, key.PublicKey, null, "0.1.0");
    }

    public static Task<HttpResponseMessage> PairAsync(HttpClient http, PairRequest request) =>
        http.PostAsJsonAsync(ChannelPaths.Pair, request, RiggingJson.Options);
}
