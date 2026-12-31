namespace Rigging.Contracts;

// What an agent says about its secret store (docs/security-model.md, "The secret store"). Metadata only: there is no
// field for a value, so a value can't be serialized by accident. Kinds and states are strings, not enums, so an older
// control plane still reads what a newer agent sends.

/// <summary>The agent's encrypted secret store, reported with <c>inventory.list</c>. Older agents leave it out.</summary>
/// <param name="State">One of <see cref="SecretStoreStates"/>.</param>
/// <param name="RecoveryKeyPending">
/// The store's one-time recovery key hasn't been confirmed as saved yet, so an admin should be shown it.
/// </param>
/// <param name="Items">What's in the store, when it's open; empty otherwise.</param>
/// <param name="RecoveryKeySavedAt">When an admin confirmed they'd saved the recovery key.</param>
public sealed record SecretStoreInfo(
    string State,
    bool RecoveryKeyPending,
    IReadOnlyList<SecretItemInfo> Items,
    DateTimeOffset? RecoveryKeySavedAt = null);

public static class SecretStoreStates
{
    /// <summary>Nothing has been stored yet, so there's no store.</summary>
    public const string None = "none";

    public const string Open = "open";

    /// <summary>Its key file is missing or doesn't fit: restore it with the recovery key.</summary>
    public const string Locked = "locked";

    /// <summary>The key fits but the contents don't check out: they were changed or damaged.</summary>
    public const string Damaged = "damaged";
}

/// <summary>One secret's metadata. Never its value.</summary>
/// <param name="Name">The name it's kept under, such as <c>connections/unifi-1a2b3c/apiKey</c>.</param>
/// <param name="Kind">One of <see cref="SecretKinds"/>, or another string from a newer agent.</param>
/// <param name="ExpiresAt">When it stops working, when that's known (for a certificate, read from the certificate).</param>
/// <param name="UsedBy">What uses it. Names are untrusted text typed by an admin: show them as text.</param>
public sealed record SecretItemInfo(
    string Name,
    string Kind,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    DateTimeOffset? ExpiresAt,
    IReadOnlyList<SecretUse> UsedBy);

/// <summary>Something that uses a secret: for <see cref="SecretUses.Connection"/>, the connection's id and name.</summary>
public sealed record SecretUse(string Kind, string Id, string Name);

public static class SecretUses
{
    public const string Connection = "connection";
}

public static class SecretKinds
{
    public const string ApiKey = "apiKey";
    public const string Password = "password";
    public const string Token = "token";
    public const string ClientSecret = "clientSecret";
    public const string Certificate = "certificate";
    public const string PrivateKey = "privateKey";
    public const string Other = "other";

    /// <summary>An adopted project's compose files and <c>.env</c>, for un-adopt, rollback and drift (at most 256 KB).</summary>
    public const string ComposeSnapshot = "compose-snapshot";
}

/// <summary>
/// <c>store.recovery</c>: with <see cref="ReceiverKey"/> (an X25519 public key the control plane made for this one
/// answer), the agent seals the waiting recovery key to it; with <see cref="Saved"/>, an admin has saved it and the
/// agent forgets it; with <see cref="SealedRecoveryKey"/> (sealed to the agent's key, <see cref="UnlockContext"/>),
/// the agent unlocks its store with it; with <see cref="Replace"/> and a receiver key, the agent makes a new recovery
/// key in place of the old one, which stops working, and seals the new one to the receiver key.
/// </summary>
/// <param name="SavedKey">
/// With <see cref="Saved"/>: which key the admin saved (<see cref="KeyHash"/>), so the agent forgets only that one.
/// </param>
public sealed record StoreRecoveryArgs(
    string? ReceiverKey = null, bool Saved = false, string? SealedRecoveryKey = null, bool Replace = false, string? SavedKey = null)
{
    public static string SecretContext(string hostId) => $"{hostId}|store.recovery";

    public static string UnlockContext(string hostId) => $"{hostId}|store.unlock";

    /// <summary>Says which recovery key was shown, as shown, without being the key: base64url SHA-256.</summary>
    public static string KeyHash(string shownKey) =>
        System.Buffers.Text.Base64Url.EncodeToString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(shownKey)));

    // A record would print the sealed key; keep it out of log lines.
    public override string ToString() => $"StoreRecoveryArgs {{ Saved = {Saved}, Replace = {Replace} }}";
}

/// <param name="SealedKey">The recovery key sealed to the receiver key, when one was asked for.</param>
/// <param name="Replaced">The key is a new one made for <see cref="StoreRecoveryArgs.Replace"/>; older agents leave it out.</param>
public sealed record StoreRecoveryResult(bool Ok, string Message, string? SealedKey = null, bool Replaced = false)
{
    // A record would print the sealed key; keep it out of log lines.
    public override string ToString() => $"StoreRecoveryResult {{ Ok = {Ok} }}";
}
