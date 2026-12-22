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
/// A tab turned off in HomePort (<see cref="TabState.Disabled"/>) shows up as such in the API, the MCP overview and
/// both schemas. The statuses come from a fixed <see cref="IAppStatusSource"/>, so no HomePort is needed.
/// </summary>
public sealed class TabStateTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    [Fact]
    public async Task A_tab_turned_off_in_HomePort_reads_as_disabled_everywhere()
    {
        await using var app = WithDisabledTab();
        var (_, token) = await AdminWithTokenAsync(app, "tab-disabled");
        using var client = Client(app, token);

        using var one = await client.GetAsync(new Uri("/api/v1/apps/tab-host/container:sonarr", UriKind.Relative), Ct);
        var tab = (await JsonAsync(one)).GetProperty("tab");
        Assert.Equal("disabled", tab.GetProperty("state").GetString());
        Assert.False(tab.GetProperty("tabs")[0].GetProperty("enabled").GetBoolean());

        using var openApi = await client.GetAsync(new Uri("/openapi/v1.json", UriKind.Relative), Ct);
        var tabStates = (await JsonAsync(openApi)).GetProperty("components").GetProperty("schemas").GetProperty("TabState").GetProperty("enum");
        Assert.Contains(tabStates.EnumerateArray(), v => v.GetString() == "disabled");

        await using var mcp = await McpClient.CreateAsync(new HttpClientTransport(
            new HttpClientTransportOptions
            {
                Endpoint = new Uri("https://localhost/mcp"),
                TransportMode = HttpTransportMode.StreamableHttp,
                AdditionalHeaders = new Dictionary<string, string> { ["Authorization"] = "Bearer " + token },
            },
            Client(app),
            ownsHttpClient: true), cancellationToken: Ct);
        var overview = Body(await mcp.CallToolAsync("rigging_overview", cancellationToken: Ct));
        Assert.Equal(1, overview.GetProperty("data").GetProperty("apps").GetProperty("byTab").GetProperty("disabled").GetInt32());

        var schema = Body(await mcp.CallToolAsync("rigging_schema", new Dictionary<string, object?> { ["name"] = "app" }, cancellationToken: Ct));
        var stateSchema = schema.GetProperty("data").GetProperty("schema").GetProperty("properties").GetProperty("tab")
            .GetProperty("properties").GetProperty("state");
        Assert.Contains(stateSchema.GetProperty("enum").EnumerateArray(), v => v.GetString() == "disabled");
    }

    private WebApplicationFactory<Program> WithDisabledTab()
    {
        var host = Inv.Host("tab-host", Inv.Snapshot(Inv.Container("sonarr", ports: [Inv.Port("0.0.0.0", 8989, 8989)])), ["192.168.0.10"]);
        var homePort = Inv.HomePort(Inv.Gate("sonarr.example.com", "192.168.0.10:8989")) with
        {
            Tabs = [new Tab("Sonarr", "https://sonarr.example.com", "Media", Enabled: false)],
        };
        var apps = Inv.Compute(homePort, host);
        Assert.Equal(TabState.Disabled, apps.App("container:sonarr", "tab-host").Tab.State);
        var fixedSource = new FixedStatuses(new StatusReport(
            Inv.Now, [.. apps.Select(a => new AppRow(a, "tab", []))], 1, new HomePortState(true, null), []));
        return fixture.App.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton<IAppStatusSource>(fixedSource)));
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
