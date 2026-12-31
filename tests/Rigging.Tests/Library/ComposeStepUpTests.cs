using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Tests.Secrets;
using Rigging.Web.Auth;
using Rigging.Web.Connections;
using Rigging.Web.Library;

namespace Rigging.Tests.Library;

public sealed class ComposeStepUpTests
{
    [Fact]
    public async Task A_pasted_file_that_runs_a_tunnel_needs_step_up_and_is_audited_as_one()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var saved = await h.Get<ConnectionsService>().SaveArcaneAsync(
            h.HostId, new("http://arcane.test:3552"), h.Arcane.ApiKey, clearKey: false, EngineHarness.Admin, h.Ct);
        Assert.True(saved.Ok, saved.Message);
        h.Docker.Containers = () => h.Arcane.Requests.Any(r => r.Line.EndsWith("action=up", StringComparison.Ordinal))
            ? [FakeDocker.Container("way-web-1", "cloudflare/cloudflared", "way")]
            : [];
        var library = h.Get<LibraryService>();
        const string yaml = "services:\n  web:\n    image: cloudflare/cloudflared:2026.1.0\n";
        var check = await library.CheckComposeAsync(h.HostId, "way", yaml, "", h.Ct);
        Assert.True(check.OpensWayIn);
        var (session, code) = await RecoveryKeyFlowTests.SessionAsync(h);
        var asked = h.Arcane.Requests.Count;

        var unconfirmed = await library.DeployComposeAsync(
            h.HostId, "way", yaml, "", check.Plan!, EngineHarness.Admin, session, null, h.Ct);
        Assert.Equal(LibraryStates.Refused, unconfirmed.State);
        Assert.Equal(asked, h.Arcane.Requests.Count);

        Assert.True(await h.Get<StepUp>().ConfirmCodeAsync(session, code, ConfirmGroup.Installs, EngineHarness.Admin.Address, h.Ct));
        var installed = await library.DeployComposeAsync(
            h.HostId, "way", yaml, "", check.Plan!, EngineHarness.Admin, session, null, h.Ct);
        Assert.Equal(LibraryStates.Running, installed.State);

        var audited = await AgentTestHost.WithDbAsync(h.App, db => db.Audit.Select(a => a.Action).ToListAsync(h.Ct));
        Assert.Contains("library.tunnel", audited);
        Assert.DoesNotContain("library.compose", audited);
    }
}
