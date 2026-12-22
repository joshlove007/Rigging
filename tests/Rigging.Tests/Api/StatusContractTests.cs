using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Client;
using Rigging.Tests.Status;
using Rigging.Web.HomePort;
using Rigging.Web.Status;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

/// <summary>
/// The status contract's newer values reach every reader: a tab turned off in HomePort (<see cref="TabState.Disabled"/>),
/// a route HomePort has but its gate doesn't serve (<see cref="RouteState.NotServed"/>), the gate app's owner and the
/// overall health verdict, in the API, the MCP overview and both schemas. The statuses come from a fixed
/// <see cref="IAppStatusSource"/>, so no HomePort is needed.
/// </summary>
public sealed class StatusContractTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    [Fact]
    public async Task New_status_values_reach_the_api_the_overview_and_both_schemas()
    {
        await using var app = WithFixedStatus();
        var (_, token) = await AdminWithTokenAsync(app, "status-contract");
        using var client = Client(app, token);

        using var sonarrResponse = await client.GetAsync(new Uri("/api/v1/apps/contract-host/container:sonarr", UriKind.Relative), Ct);
        var sonarr = await JsonAsync(sonarrResponse);
        Assert.Equal("disabled", sonarr.GetProperty("tab").GetProperty("state").GetString());
        var tab = sonarr.GetProperty("tab").GetProperty("tabs")[0];
        Assert.False(tab.GetProperty("enabled").GetBoolean());
        Assert.Equal("rigging", tab.GetProperty("owner").GetString());
        Assert.Equal("container:sonarr", tab.GetProperty("ownerRef").GetString());
        Assert.Equal(1, tab.GetProperty("gatedAppId").GetInt32());
        Assert.True(tab.GetProperty("docked").GetBoolean());
        Assert.False(string.IsNullOrWhiteSpace(tab.GetProperty("whoSees").GetString()));

        using var radarrResponse = await client.GetAsync(new Uri("/api/v1/apps/contract-host/container:radarr", UriKind.Relative), Ct);
        var radarr = await JsonAsync(radarrResponse);
        Assert.Equal("notServed", radarr.GetProperty("route").GetProperty("state").GetString());
        var route = radarr.GetProperty("route").GetProperty("routes")[0];
        Assert.Equal("rigging", route.GetProperty("owner").GetString());
        Assert.Equal("container:radarr", route.GetProperty("ownerRef").GetString());
        Assert.False(route.GetProperty("served").GetBoolean());
        Assert.False(string.IsNullOrEmpty(radarr.GetProperty("health").GetProperty("overall").GetString()));

        using var immichResponse = await client.GetAsync(new Uri("/api/v1/apps/contract-host/compose:immich", UriKind.Relative), Ct);
        var immichHealth = (await JsonAsync(immichResponse)).GetProperty("health");
        Assert.Equal("partlyRunning", immichHealth.GetProperty("overall").GetString());
        Assert.Equal("partlyRunning", immichHealth.GetProperty("containers").GetString());

        using var openApiResponse = await client.GetAsync(new Uri("/openapi/v1.json", UriKind.Relative), Ct);
        var schemas = (await JsonAsync(openApiResponse)).GetProperty("components").GetProperty("schemas");
        Assert.Contains("disabled", Enum(schemas.GetProperty("TabState")));
        Assert.Contains("notServed", Enum(schemas.GetProperty("RouteState")));
        Assert.Contains("homeport", Enum(schemas.GetProperty("HomePortOwner")));
        Assert.Contains("rigging", Enum(schemas.GetProperty("HomePortOwner")));
        Assert.Contains("notRunning", Enum(schemas.GetProperty("HealthVerdict")));
        Assert.Contains("partlyRunning", Enum(schemas.GetProperty("HealthVerdict")));
        Assert.Contains("partlyRunning", Enum(schemas.GetProperty("ContainerHealth")));
        Assert.True(schemas.GetProperty("HealthStatus").GetProperty("properties").TryGetProperty("overall", out _));
        var tabProperties = schemas.GetProperty("Tab").GetProperty("properties");
        foreach (var name in new[] { "owner", "ownerRef", "gatedAppId", "docked", "whoSees" })
        {
            Assert.True(tabProperties.TryGetProperty(name, out _), name);
        }

        await using var mcp = await McpClient.CreateAsync(new HttpClientTransport(
            new HttpClientTransportOptions
            {
                Endpoint = new Uri("https://localhost/mcp"),
                TransportMode = HttpTransportMode.StreamableHttp,
                AdditionalHeaders = new Dictionary<string, string> { ["Authorization"] = "Bearer " + token },
            },
            Client(app),
            ownsHttpClient: true), cancellationToken: Ct);
        var apps = Body(await mcp.CallToolAsync("rigging_overview", cancellationToken: Ct)).GetProperty("data").GetProperty("apps");
        Assert.Equal(1, apps.GetProperty("byTab").GetProperty("disabled").GetInt32());
        Assert.Equal(1, apps.GetProperty("byRoute").GetProperty("notServed").GetInt32());
        var problems = apps.GetProperty("problems");
        Assert.Equal(1, problems.GetProperty("notServed").GetInt32());
        Assert.Equal(1, problems.GetProperty("partlyRunning").GetInt32());
        Assert.True(problems.GetProperty("unhealthy").GetInt32() >= 1);
        Assert.True(problems.GetProperty("total").GetInt32() >= 2);
        Assert.Equal(1, apps.GetProperty("byHealth").GetProperty("partlyRunning").GetInt32());

        var schema = Body(await mcp.CallToolAsync("rigging_schema", new Dictionary<string, object?> { ["name"] = "app" }, cancellationToken: Ct))
            .GetProperty("data").GetProperty("schema").GetProperty("properties");
        Assert.Contains("disabled", Enum(schema.GetProperty("tab").GetProperty("properties").GetProperty("state")));
        Assert.Contains("notServed", Enum(schema.GetProperty("route").GetProperty("properties").GetProperty("state")));
        Assert.Contains("homeport", Enum(schema.GetProperty("route").GetProperty("properties").GetProperty("routes").GetProperty("items")
            .GetProperty("properties").GetProperty("owner")));
        Assert.Contains("unhealthy", Enum(schema.GetProperty("health").GetProperty("properties").GetProperty("overall")));
        var tabItem = schema.GetProperty("tab").GetProperty("properties").GetProperty("tabs").GetProperty("items").GetProperty("properties");
        Assert.Contains("homeport", Enum(tabItem.GetProperty("owner")));
        Assert.True(tabItem.TryGetProperty("whoSees", out _));
        Assert.True(tabItem.TryGetProperty("gatedAppId", out _));

        // Tab names, categories, owner refs and addresses come from HomePort: the whole tab column is fenced.
        var fenced = Body(await mcp.CallToolAsync("rigging_get", new Dictionary<string, object?> { ["path"] = "apps/contract-host/container:sonarr" }, cancellationToken: Ct));
        Assert.Contains(fenced.GetProperty("untrusted").EnumerateArray(), p => p.GetString() == "data.tab");
        Assert.Equal("container:sonarr", fenced.GetProperty("data").GetProperty("tab").GetProperty("tabs")[0].GetProperty("ownerRef").GetString());
        Assert.Contains("partlyRunning", Enum(schema.GetProperty("health").GetProperty("properties").GetProperty("overall")));
    }

    private WebApplicationFactory<Program> WithFixedStatus()
    {
        var host = Inv.Host("contract-host", Inv.Snapshot(
            Inv.Container("sonarr", ports: [Inv.Port("0.0.0.0", 8989, 8989)]),
            Inv.Container("radarr", ports: [Inv.Port("0.0.0.0", 7878, 7878)]),
            Inv.Container("immich-server", project: "immich", service: "server"),
            Inv.Container("immich-db", project: "immich", service: "db", state: Rigging.Contracts.ContainerState.Exited)), ["192.168.0.10"]);
        var homePort = Inv.HomePort(
            Inv.Gate("sonarr.example.com", "192.168.0.10:8989") with { Id = 1 },
            Inv.Gate("radarr.example.com", "192.168.0.10:7878") with
            {
                Served = false,
                Owner = HomePortOwner.Rigging,
                OwnerRef = "container:radarr",
            }) with
        {
            Tabs =
            [
                new Tab("Sonarr", "https://sonarr.example.com", "Media", Enabled: false, Owner: HomePortOwner.Rigging,
                    OwnerRef: "container:sonarr", GatedAppId: 1, Docked: true, Id: 5, Group: 1, GroupMax: 0),
            ],
        };
        var apps = Inv.Compute(homePort, host);
        Assert.Equal(TabState.Disabled, apps.App("container:sonarr", "contract-host").Tab.State);
        Assert.Equal(RouteState.NotServed, apps.App("container:radarr", "contract-host").Route.State);
        Assert.Equal(HealthVerdict.PartlyRunning, apps.App("compose:immich", "contract-host").Health.Overall);
        var fixedSource = new FixedStatuses(new StatusReport(
            Inv.Now, [.. apps.Select(a => new AppRow(a, "contract", []))], 1, new HomePortState(true, null), []));
        return fixture.App.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton<IAppStatusSource>(fixedSource)));
    }

    // An enum schema, or a nullable one written as anyOf/oneOf with a null branch.
    private static List<string?> Enum(JsonElement schema)
    {
        if (schema.TryGetProperty("enum", out var values))
        {
            return [.. values.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString())];
        }

        foreach (var key in new[] { "anyOf", "oneOf" })
        {
            if (schema.TryGetProperty(key, out var branches))
            {
                return [.. branches.EnumerateArray().SelectMany(Enum)];
            }
        }

        return [];
    }

    private static JsonElement Body(ModelContextProtocol.Protocol.CallToolResult result)
    {
        var text = Assert.IsType<ModelContextProtocol.Protocol.TextContentBlock>(Assert.Single(result.Content)).Text;
        using var doc = JsonDocument.Parse(text);
        return doc.RootElement.Clone();
    }

    private sealed class FixedStatuses(StatusReport report) : IAppStatusSource
    {
        public Task<StatusReport> GetAsync(CancellationToken ct) => Task.FromResult(report);
    }
}
