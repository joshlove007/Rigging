using System.Security.Cryptography;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Secrets;

/// <summary>
/// <c>store.recovery</c>, and the store's metadata for <c>inventory.list</c>. The recovery key leaves the agent only
/// sealed to a key the control plane made for that one answer, so a proxy reading the channel can't see it.
/// </summary>
internal sealed class StoreOperations(SecretStore store, string hostId)
{
    public SecretStoreInfo Info() => store.Info();

    public StoreRecoveryResult Recovery(StoreRecoveryArgs args)
    {
        try
        {
            if (args.Saved)
            {
                return store.ForgetRecoveryKey()
                    ? new(true, "Saved. The agent no longer keeps the recovery key, so keep your copy safe.")
                    : new(true, "No recovery key was waiting.");
            }

            if (args.ReceiverKey is not { Length: > 0 } receiver)
            {
                return new(false, "Nothing to seal the recovery key to.");
            }

            if (store.PendingRecoveryKey() is not { } key)
            {
                return new(false, store.Info().State == SecretStoreStates.None
                    ? "This host's agent hasn't stored any secrets yet, so it has no recovery key."
                    : "The recovery key was already saved. The agent doesn't keep it, so it can't be shown again.");
            }

            return new(true, "Save the recovery key somewhere safe, away from this host's backups.",
                SealedSecrets.Seal(receiver, SecretStore.FormatRecoveryKey(key), StoreRecoveryArgs.SecretContext(hostId)));
        }
        catch (AgentRefusal e)
        {
            return new(false, e.Message);
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException
            or PlatformNotSupportedException or IOException or UnauthorizedAccessException)
        {
            return new(false, "The agent couldn't hand over the recovery key.");
        }
    }
}
