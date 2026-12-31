using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Agent.Secrets;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Web.Agents;
using Rigging.Web.Connections;

namespace Rigging.Tests.Secrets;

public sealed class RecoveryKeyFlowTests
{
    [Fact]
    public async Task An_admin_is_shown_the_recovery_key_until_saved_and_Rigging_only_ever_sees_metadata()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var keys = h.Get<RecoveryKeys>();
        Assert.False((await keys.ShowAsync(h.HostId, EngineHarness.Admin, h.Ct)).Ok);

        var saved = await h.Get<ConnectionsService>().SaveArcaneAsync(
            h.HostId, new("http://arcane.test:3552"), h.Arcane.ApiKey, clearKey: false, EngineHarness.Admin, h.Ct);
        Assert.True(saved.Ok, saved.Message);
        var before = await SnapshotAsync(h);
        Assert.True(before.Secrets!.RecoveryKeyPending);
        var item = Assert.Single(before.Secrets.Items);
        Assert.Equal(("settings/arcane-api-key", SecretKinds.ApiKey, "Arcane"), (item.Name, item.Kind, item.UsedBy.Single().Name));

        var shown = await keys.ShowAsync(h.HostId, EngineHarness.Admin, h.Ct);
        var shownAgain = await keys.ShowAsync(h.HostId, EngineHarness.Admin, h.Ct);
        Assert.True(shown.Ok, shown.Message);
        Assert.NotNull(SecretStore.NormalizeRecoveryKey(shown.Key));
        Assert.Equal(shown.Key, shownAgain.Key);
        Assert.DoesNotContain(shown.Key!, shown.ToString(), StringComparison.Ordinal);

        Assert.True((await keys.SavedAsync(h.HostId, EngineHarness.Admin, h.Ct)).Ok);
        var after = await SnapshotAsync(h);
        Assert.False(after.Secrets!.RecoveryKeyPending);
        Assert.NotNull(after.Secrets.RecoveryKeySavedAt);
        Assert.False((await keys.ShowAsync(h.HostId, EngineHarness.Admin, h.Ct)).Ok);

        // The state folder restored without its key file: the store is locked until the key is entered on the page.
        File.Delete(Path.Combine(h.StateDirectory, SecretStore.KeyFileName));
        Assert.Equal(SecretStoreStates.Locked, (await SnapshotAsync(h)).Secrets!.State);
        Assert.False((await keys.UnlockAsync(h.HostId, "not the key", EngineHarness.Admin, h.Ct)).Ok);
        var unlocked = await keys.UnlockAsync(h.HostId, shown.Key!.ToLowerInvariant(), EngineHarness.Admin, h.Ct);
        Assert.True(unlocked.Ok, unlocked.Message);
        var reopened = await SnapshotAsync(h);
        Assert.Equal(SecretStoreStates.Open, reopened.Secrets!.State);
        Assert.Equal("settings/arcane-api-key", Assert.Single(reopened.Secrets.Items).Name);

        var recorded = await AgentTestHost.WithDbAsync(h.App, async db =>
            string.Join('\n', await db.Audit.Select(a => a.Action + " " + a.Details).ToListAsync(h.Ct))
            + string.Join('\n', await db.Inventories.Select(i => i.SnapshotJson).ToListAsync(h.Ct)));
        Assert.Contains("store.recovery.show", recorded, StringComparison.Ordinal);
        Assert.Contains("store.recovery.saved", recorded, StringComparison.Ordinal);
        Assert.Contains("store.recovery.unlock", recorded, StringComparison.Ordinal);
        foreach (var secret in new[] { h.Arcane.ApiKey, shown.Key!, SecretStore.NormalizeRecoveryKey(shown.Key)! })
        {
            Assert.DoesNotContain(secret, recorded + h.AgentLog, StringComparison.Ordinal);
        }
    }

    private static async Task<InventorySnapshot> SnapshotAsync(EngineHarness h)
    {
        await h.Get<InventoryRefresh>().RefreshNowAsync(h.HostId, h.Ct);
        var json = await AgentTestHost.WithDbAsync(h.App, db =>
            db.Inventories.Where(i => i.HostId == h.HostId).Select(i => i.SnapshotJson).SingleAsync(h.Ct));
        return JsonSerializer.Deserialize<InventorySnapshot>(json, RiggingJson.Options)!;
    }
}
