namespace Rigging.Web.Alerts;

/// <summary>
/// What the Alerts page does. Saving also warns the channels being left: the watcher sends "Alert settings changed"
/// through the new settings, and this sends it through the old ones too when they went elsewhere, so whoever moved the
/// alerts away can't do it unnoticed. That warning is stored in the outbox in the same transaction as the change, so
/// the change is never saved without it.
/// </summary>
internal sealed class AlertsAdmin(AlertSettingsStore store, AlertSender sender, AlertOutbox outbox, TimeProvider time)
{
    public async Task<string?> SaveAsync(AlertSettings draft, AlertSecretsInput input, string actor, string? address, CancellationToken ct)
    {
        var queued = false;
        var refused = await store.SaveAsync(draft, input, actor, address, ct, async (db, before, after) =>
        {
            if (!before.Settings.AnyChannel || Destinations(before) == Destinations(after))
            {
                return;
            }

            var alert = new Alert(AlertEvent.AlertsChanged, "Alerts now go elsewhere",
                $"{AlertPayload.Short(actor)} changed where Rigging's alerts go: now {AlertSettingsStore.Describe(after.Settings)}. "
                + "If that wasn't expected, check Settings > Alerts.", time.GetUtcNow(), "alerts-moved");
            outbox.Add(db, await AlertSender.SnapshotAsync(db, alert, before, ct));
            queued = true;
        });
        if (queued && refused is null)
        {
            sender.Wake();
        }

        return refused;
    }

    public Task<IReadOnlyList<ChannelResult>> TestAsync(AlertChannel channel, CancellationToken ct) => sender.TestAsync(channel, ct);

    // Where alerts go, secrets included in the comparison (never shown): a new webhook URL on the same host is a move.
    private static string Destinations(AlertConfig config)
    {
        var s = config.Settings;
        return string.Join('\n',
            s.Email.Enabled ? "email:" + string.Join(',', s.Email.AdminIds) : "",
            s.Webhook.Enabled ? "webhook:" + config.Secrets.WebhookUrl : "",
            s.Ntfy.Enabled ? "ntfy:" + s.Ntfy.Server + "/" + config.Secrets.NtfyTopic : "");
    }
}
