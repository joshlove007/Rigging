using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Agent.Secrets;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Web.Agents;
using Rigging.Web.Auth;
using Rigging.Web.Connections;
using Rigging.Web.Data;

namespace Rigging.Tests.Secrets;

public sealed class RecoveryKeyFlowTests
{
    [Fact]
    public async Task An_admin_is_shown_the_recovery_key_until_saved_and_Rigging_only_ever_sees_metadata()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var keys = h.Get<RecoveryKeys>();
        var (session, code) = await SessionAsync(h);

        var saved = await h.Get<ConnectionsService>().SaveArcaneAsync(
            h.HostId, new("http://arcane.test:3552"), h.Arcane.ApiKey, clearKey: false, EngineHarness.Admin, h.Ct);
        Assert.True(saved.Ok, saved.Message);
        var before = await SnapshotAsync(h);
        Assert.True(before.Secrets!.RecoveryKeyPending);
        var item = Assert.Single(before.Secrets.Items);
        Assert.Equal(("settings/arcane-api-key", SecretKinds.ApiKey, "Arcane"), (item.Name, item.Kind, item.UsedBy.Single().Name));

        // Nothing is done with a recovery key until the session confirms it's the admin.
        var unconfirmed = await keys.ShowAsync(h.HostId, EngineHarness.Admin, session, h.Ct);
        Assert.False(unconfirmed.Ok);
        Assert.Null(unconfirmed.Key);
        Assert.False((await keys.ReplaceAsync(h.HostId, EngineHarness.Admin, session, h.Ct)).Ok);
        Assert.False((await keys.UnlockAsync(h.HostId, "anything", EngineHarness.Admin, session, h.Ct)).Ok);
        Assert.True((await SnapshotAsync(h)).Secrets!.RecoveryKeyPending);
        Assert.True(await h.Get<StepUp>().ConfirmCodeAsync(session, code, ConfirmGroup.Recovery, EngineHarness.Admin.Address, h.Ct));
        Assert.False((await keys.ShowAsync(h.HostId, EngineHarness.Admin, "another-session", h.Ct)).Ok);

        var shown = await keys.ShowAsync(h.HostId, EngineHarness.Admin, session, h.Ct);
        var shownAgain = await keys.ShowAsync(h.HostId, EngineHarness.Admin, session, h.Ct);
        Assert.True(shown.Ok, shown.Message);
        Assert.NotNull(SecretStore.NormalizeRecoveryKey(shown.Key));
        Assert.Equal(shown.Key, shownAgain.Key);
        Assert.DoesNotContain(shown.Key!, shown.ToString(), StringComparison.Ordinal);

        Assert.True((await keys.SavedAsync(h.HostId, EngineHarness.Admin, shown.Key!, h.Ct)).Ok);
        var after = await SnapshotAsync(h);
        Assert.False(after.Secrets!.RecoveryKeyPending);
        Assert.NotNull(after.Secrets.RecoveryKeySavedAt);
        Assert.False((await keys.ShowAsync(h.HostId, EngineHarness.Admin, session, h.Ct)).Ok);

        // Replacing makes a new key, shown once, and the old one stops working.
        var replaced = await keys.ReplaceAsync(h.HostId, EngineHarness.Admin, session, h.Ct);
        Assert.True(replaced.Ok, replaced.Message);
        Assert.NotNull(SecretStore.NormalizeRecoveryKey(replaced.Key));
        Assert.NotEqual(shown.Key, replaced.Key);
        Assert.True((await SnapshotAsync(h)).Secrets!.RecoveryKeyPending);
        // Saving the key shown before the replace doesn't drop the new one unseen.
        Assert.False((await keys.SavedAsync(h.HostId, EngineHarness.Admin, shown.Key!, h.Ct)).Ok);
        Assert.True((await SnapshotAsync(h)).Secrets!.RecoveryKeyPending);
        Assert.True((await keys.SavedAsync(h.HostId, EngineHarness.Admin, replaced.Key!, h.Ct)).Ok);
        Assert.False((await SnapshotAsync(h)).Secrets!.RecoveryKeyPending);

        // The state folder restored without its key file: the store is locked until a key is entered on the page.
        File.Delete(Path.Combine(h.StateDirectory, SecretStore.KeyFileName));
        Assert.Equal(SecretStoreStates.Locked, (await SnapshotAsync(h)).Secrets!.State);
        Assert.False((await keys.UnlockAsync(h.HostId, "not the key", EngineHarness.Admin, session, h.Ct)).Ok);
        Assert.False((await keys.UnlockAsync(h.HostId, shown.Key!, EngineHarness.Admin, session, h.Ct)).Ok);
        var unlocked = await keys.UnlockAsync(h.HostId, replaced.Key!.ToLowerInvariant(), EngineHarness.Admin, session, h.Ct);
        Assert.True(unlocked.Ok, unlocked.Message);
        var reopened = await SnapshotAsync(h);
        Assert.Equal(SecretStoreStates.Open, reopened.Secrets!.State);
        Assert.Equal("settings/arcane-api-key", Assert.Single(reopened.Secrets.Items).Name);

        var recorded = await AgentTestHost.WithDbAsync(h.App, async db =>
            string.Join('\n', await db.Audit.Select(a => a.Action + " " + a.Details).ToListAsync(h.Ct))
            + string.Join('\n', await db.Inventories.Select(i => i.SnapshotJson).ToListAsync(h.Ct)));
        foreach (var action in new[] { "admin.stepup", "store.recovery.show", "store.recovery.saved", "store.recovery.replace", "store.recovery.unlock" })
        {
            Assert.Contains(action, recorded, StringComparison.Ordinal);
        }

        foreach (var secret in new[] { h.Arcane.ApiKey, shown.Key!, replaced.Key!, SecretStore.NormalizeRecoveryKey(replaced.Key)! })
        {
            Assert.DoesNotContain(secret, recorded + h.AgentLog, StringComparison.Ordinal);
        }
    }

    // An admin with Rigging's authenticator and a live session, and a code that confirms it now.
    internal static async Task<(string Session, string Code)> SessionAsync(EngineHarness h)
    {
        var secret = Rigging.Web.Auth.Totp.NewSecret();
        var session = AdminSessions.HashToken(Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)));
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            var protector = h.App.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector(SignInFlow.TotpPurpose);
            var admin = new Admin
            {
                UserName = "alex", PasswordHash = "x", CreatedAt = DateTimeOffset.UtcNow, CredentialStamp = "stamp",
                TotpSecretProtected = protector.Protect(Rigging.Web.Auth.Totp.ToBase32(secret)),
            };
            db.Admins.Add(admin);
            await db.SaveChangesAsync(h.Ct);
            var now = DateTimeOffset.UtcNow;
            db.AdminSessions.Add(new AdminSession
            {
                Id = session, AdminId = admin.Id, CreatedAt = now, LastSeenAt = now, ExpiresAt = now + AdminSessions.IdleTimeout,
            });
            return await db.SaveChangesAsync(h.Ct);
        });
        var code = Rigging.Web.Auth.Totp.Code(secret, Rigging.Web.Auth.Totp.StepAt(DateTimeOffset.UtcNow));
        return (session, code);
    }

    private static async Task<InventorySnapshot> SnapshotAsync(EngineHarness h)
    {
        await h.Get<InventoryRefresh>().RefreshNowAsync(h.HostId, h.Ct);
        var json = await AgentTestHost.WithDbAsync(h.App, db =>
            db.Inventories.Where(i => i.HostId == h.HostId).Select(i => i.SnapshotJson).SingleAsync(h.Ct));
        return JsonSerializer.Deserialize<InventorySnapshot>(json, RiggingJson.Options)!;
    }
}
