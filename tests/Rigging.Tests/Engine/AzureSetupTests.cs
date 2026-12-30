using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Tests.Channel;
using Rigging.Web.Connections;
using Rigging.Web.DnsRecords;

namespace Rigging.Tests.Engine;

public sealed class AzureSetupTests
{
    private static readonly string Sub = "5b1f2f55-7a37-4ac4-9c1c-6f0d1d3c9a10";

    [Fact]
    public async Task Signing_in_makes_an_app_with_a_role_on_only_the_chosen_zones()
    {
        await using var h = await EngineHarness.StartAsync();
        h.Azure.AccountZones.AddRange([$"{Sub}/rg/one.example.com", $"{Sub}/rg/two.example.com", $"{Sub}/rg/other.example.com"]);
        var setup = h.Get<AzureSetupService>();

        var signIn = await setup.StartSignInAsync(h.HostId, null, null, EngineHarness.Admin, h.Ct);
        var status = await setup.GetSignInAsync(h.HostId, signIn.SessionId!, h.Ct);
        var zones = status.Zones.Where(z => z.Zone != "other.example.com").Select(z => z.Line).ToList();
        var made = await setup.CreateAsync(
            h.HostId, signIn.SessionId!, "Home zones", zones, null, null, EngineHarness.Admin, h.Ct);

        Assert.Equal("ABCD-EFGH", signIn.UserCode);
        Assert.Equal((AzureSignInStates.SignedIn, 3), (status.State, status.Zones.Count));
        Assert.True(made.Ok, made.Message);
        Assert.Equal(2, h.Azure.Setup.Count(c => c.Contains("/roleAssignments/", StringComparison.Ordinal)));
        Assert.DoesNotContain(h.Azure.Setup, c => c.Contains("other.example.com", StringComparison.Ordinal));
        Assert.Contains("made-secret", h.Azure.Secrets);
        Assert.Equal(["one.example.com", "two.example.com"], (await h.Get<DnsService>().ZonesAsync(h.Ct)).Select(z => z.Zone));

        var stored = await AgentTestHost.WithDbAsync(h.App, async db =>
            string.Join('\n', await db.Audit.Select(a => a.Details).ToListAsync(h.Ct)));
        Assert.DoesNotContain("made-secret", stored + h.AgentLog, StringComparison.Ordinal);
        Assert.DoesNotContain("user-refresh", stored + h.AgentLog, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_refused_role_assignment_removes_the_app_again()
    {
        await using var h = await EngineHarness.StartAsync();
        h.Azure.AccountZones.Add($"{Sub}/rg/one.example.com");
        h.Azure.RefuseRoles = true;
        var setup = h.Get<AzureSetupService>();
        var signIn = await setup.StartSignInAsync(h.HostId, null, null, EngineHarness.Admin, h.Ct);
        var status = await setup.GetSignInAsync(h.HostId, signIn.SessionId!, h.Ct);

        var made = await setup.CreateAsync(
            h.HostId, signIn.SessionId!, "Zones", [status.Zones[0].Line], null, null, EngineHarness.Admin, h.Ct);

        Assert.False(made.Ok);
        Assert.Contains("User Access Administrator", made.Message, StringComparison.Ordinal);
        Assert.Equal("DELETE /v1.0/applications/object-1", h.Azure.Setup[^1]);
        Assert.Empty(await h.Get<DnsService>().ZonesAsync(h.Ct));
    }
}
