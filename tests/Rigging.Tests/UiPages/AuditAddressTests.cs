using System.Net;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Tests.Api;
using Rigging.Web.Agents;
using Rigging.Web.Api;
using Rigging.Web.Auth;
using Rigging.Web.Settings;
using Rigging.Web.Status;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.UiPages;

/// <summary>Live-page actions record the browser's address in the audit trail, as sign-in does.</summary>
public sealed class AuditAddressTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    [Fact]
    public async Task A_circuit_takes_the_address_of_the_connection_that_opens_or_reconnects_it()
    {
        var accessor = fixture.App.Services.GetRequiredService<IHttpContextAccessor>();
        await using var scope = fixture.App.Services.CreateAsyncScope();
        var handler = scope.ServiceProvider.GetServices<CircuitHandler>().OfType<CircuitClientHandler>().Single();
        var client = scope.ServiceProvider.GetRequiredService<CircuitClient>();

        accessor.HttpContext = Connection("203.0.113.20");
        await handler.OnCircuitOpenedAsync(null!, Ct);
        Assert.Equal("203.0.113.20", client.Address);

        accessor.HttpContext = Connection("2001:db8::21");
        await handler.OnConnectionUpAsync(null!, Ct);
        Assert.Equal("2001:db8::21", client.Address);

        accessor.HttpContext = null;
        await handler.OnConnectionUpAsync(null!, Ct);
        Assert.Equal("2001:db8::21", client.Address);
    }

    [Fact]
    public async Task Pairing_wiring_removal_settings_and_tokens_are_audited_with_the_address()
    {
        var admin = await AddAdminAsync(fixture.App, "audit-address");
        const string actor = "admin audit-address";
        await AddHostAsync(fixture.App, "addr-host", "addr-host");

        await WithDbAsync(fixture.App, async db =>
        {
            await fixture.App.Services.GetRequiredService<PairingCodes>()
                .CreateAsync(db, admin.Id, "addr-new", null, "203.0.113.1", Ct);
            Assert.Null(HostWirings.TryParse(true, null, "192.0.2.5", out var wiring));
            await HostWirings.SetAsync(db, "addr-host", wiring, actor, "203.0.113.2", Ct);
            Assert.True(await fixture.App.Services.GetRequiredService<Hosts>().RemoveAsync(db, admin.Id, "addr-host", "203.0.113.3", Ct));
            await HomePortSettings.SetUrlAsync(db, null, actor, "203.0.113.4", Ct);
            var (_, summary) = await ApiTokens.CreateAsync(db, admin.Id, actor, "203.0.113.5", "audit address", 7, null, TimeProvider.System, Ct);
            Assert.True(await ApiTokens.RevokeAsync(db, summary.Id, actor, "203.0.113.6", TimeProvider.System, Ct));
        });

        await WithDbAsync(fixture.App, async db =>
        {
            var entries = await db.Audit.AsNoTracking()
                .Where(a => a.Actor == actor || (a.Action == "host.removed" && a.Details!.Contains("addr-host")))
                .ToListAsync(Ct);
            string? AddressOf(string action, string detail) =>
                entries.Single(a => a.Action == action && a.Details!.Contains(detail, StringComparison.Ordinal)).Address;

            Assert.Equal("203.0.113.1", AddressOf("pairing.created", "addr-new"));
            Assert.Equal("203.0.113.2", AddressOf("host.wiring", "addr-host"));
            Assert.Equal("203.0.113.3", AddressOf("host.removed", "addr-host"));
            Assert.Equal("203.0.113.4", AddressOf("settings.homeport.url", "cleared"));
            Assert.Equal("203.0.113.5", AddressOf("apitoken.create", "audit address"));
            Assert.Equal("203.0.113.6", AddressOf("apitoken.revoke", "audit address"));
        });
    }

    private static DefaultHttpContext Connection(string address) =>
        new() { Connection = { RemoteIpAddress = IPAddress.Parse(address) } };
}
