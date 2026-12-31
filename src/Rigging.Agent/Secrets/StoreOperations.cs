using System.Security.Cryptography;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Secrets;

/// <summary>
/// <c>store.recovery</c>, and the store's metadata for <c>inventory.list</c>. The recovery key leaves the agent only
/// sealed to a key the control plane made for that one answer, and comes back to unlock the store only sealed to the
/// agent's own key, so a proxy reading the channel never sees it.
/// </summary>
internal sealed class StoreOperations(SecretStore store, string hostId, string sealingKeyPath)
{
    public SecretStoreInfo Info() => store.Info();

    public StoreRecoveryResult Recovery(StoreRecoveryArgs args)
    {
        try
        {
            if (args.Saved)
            {
                if (store.ForgetRecoveryKey(args.SavedKey))
                {
                    return new(true, "Saved. The agent no longer keeps the recovery key, so keep your copy safe.");
                }

                return store.PendingRecoveryKey() is null
                    ? new(true, "No recovery key was waiting.")
                    : new(false, "The recovery key was replaced since it was shown, so that one no longer works. Show the new one.");
            }

            if (args.SealedRecoveryKey is { } box)
            {
                var key = SealedSecrets.Open(File.ReadAllText(sealingKeyPath), box, StoreRecoveryArgs.UnlockContext(hostId));
                return new(true, store.Restore(key));
            }

            if (args.ReceiverKey is not { Length: > 0 } receiver)
            {
                return new(false, "Nothing to seal the recovery key to.");
            }

            if (args.Replace)
            {
                var replaced = store.ReplaceRecoveryKey();
                return new(true, "The old recovery key no longer works. Save this new one somewhere safe, away from this host's backups.",
                    SealedSecrets.Seal(receiver, SecretStore.FormatRecoveryKey(replaced), StoreRecoveryArgs.SecretContext(hostId)), Replaced: true);
            }

            if (store.PendingRecoveryKey() is not { } pending)
            {
                return new(false, store.Info().State == SecretStoreStates.None
                    ? "This host's agent hasn't stored any secrets yet, so it has no recovery key."
                    : "The recovery key was already saved. The agent doesn't keep it, so it can't be shown again.");
            }

            return new(true, "Save the recovery key somewhere safe, away from this host's backups.",
                SealedSecrets.Seal(receiver, SecretStore.FormatRecoveryKey(pending), StoreRecoveryArgs.SecretContext(hostId)));
        }
        catch (AgentRefusal e)
        {
            return new(false, e.Message);
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException
            or PlatformNotSupportedException or IOException or UnauthorizedAccessException)
        {
            return new(false, args.SealedRecoveryKey is not null
                ? "The agent couldn't read the recovery key. Pair the host again if this keeps happening."
                : "The agent couldn't hand over the recovery key.");
        }
    }
}
