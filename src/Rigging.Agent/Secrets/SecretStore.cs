using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Secrets;

/// <summary>
/// A secret as the store keeps it. <see cref="Origin"/> is the only address it may be sent to, when it's bound to one.
/// </summary>
internal sealed record StoredSecret(
    string Name, string Kind, string Value, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt, DateTimeOffset? ExpiresAt,
    IReadOnlyList<SecretUse> UsedBy, string? Origin = null)
{
    // A record would print the value; never let it reach a log line.
    public override string ToString() => $"StoredSecret {{ {Name} }}";

    public SecretItemInfo Info() => new(Name, Kind, CreatedAt, UpdatedAt, ExpiresAt, UsedBy);
}

/// <summary>A value to keep, with what uses it.</summary>
internal sealed record SecretPut(
    string Kind, string Value, IReadOnlyList<SecretUse> UsedBy, string? Origin = null, DateTimeOffset? ExpiresAt = null)
{
    public override string ToString() => $"SecretPut {{ {Kind} }}";
}

/// <summary>
/// The agent's one encrypted store for every secret it keeps (docs/security-model.md, "The secret store"). The secrets
/// and their metadata are one AES-256-GCM payload in <c>secrets/store.json</c>, under a random data key. That key is
/// kept only wrapped: by the machine key in <c>secret-store.key</c>, a separate owner-only file, and by the one-time
/// recovery key, which an admin is shown once and which unlocks the store on a new machine. Any change to the file
/// makes it fail to open rather than give wrong values. The store is made with the first secret saved.
/// </summary>
internal sealed partial class SecretStore
{
    public const string Folder = "secrets";
    public const string KeyFileName = "secret-store.key";

    /// <summary>
    /// Names under this prefix are the agent's own (its alert target, the project registry's HMAC key), made by the
    /// agent itself: only <see cref="ChangeReserved"/> writes them, so no operation that takes a name or a sealed
    /// secret from the control plane can choose or overwrite one.
    /// </summary>
    public const string ReservedPrefix = "rigging/";

    public static bool IsReserved(string name) => name.StartsWith(ReservedPrefix, StringComparison.Ordinal);

    private const int Version = 1;
    private const int KeyLength = 32;
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int RecoveryLength = 52;

    // Crockford base32, read back case-insensitively with O as 0 and I or L as 1, as pairing codes are.
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    private static readonly TimeSpan LockWait = TimeSpan.FromSeconds(10);

    private readonly Lock _lock = new();
    private readonly TimeProvider _time;

    public SecretStore(string stateDirectory, TimeProvider time, string? keyPath = null)
    {
        _time = time;
        FolderPath = Path.Combine(Path.GetFullPath(stateDirectory), Folder);
        KeyPath = Path.GetFullPath(keyPath ?? Path.Combine(stateDirectory, KeyFileName));
    }

    public string FolderPath { get; }

    public string StorePath => Path.Combine(FolderPath, "store.json");

    /// <summary>The machine key: a file of its own, apart from <see cref="StorePath"/>.</summary>
    public string KeyPath { get; }

    private string LockPath => Path.Combine(FolderPath, "store.lock");

    private sealed record Envelope(int Version, string Id, DateTimeOffset CreatedAt, string MachineKey, string? RecoveryKey, string Payload);

    private sealed record Contents(List<StoredSecret> Items, string? PendingRecoveryKey = null, DateTimeOffset? RecoveryKeySavedAt = null)
    {
        public override string ToString() => $"Contents {{ {Items.Count} items }}";
    }

    private sealed record Opened(string State, Envelope? Envelope = null, byte[]? DataKey = null, Contents? Contents = null);

    public bool Exists => File.Exists(StorePath);

    /// <summary>The metadata, never a value.</summary>
    public SecretStoreInfo Info()
    {
        try
        {
            lock (_lock)
            {
                var opened = Load();
                return opened.Contents is { } contents
                    ? new(opened.State, contents.PendingRecoveryKey is not null,
                        [.. contents.Items.OrderBy(i => i.Name, StringComparer.Ordinal).Select(i => i.Info())],
                        contents.RecoveryKeySavedAt)
                    : new(opened.State, false, []);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new(SecretStoreStates.Damaged, false, []);
        }
    }

    /// <summary>The secret, or null when there's none or the store can't be opened.</summary>
    public StoredSecret? Get(string name) => List().FirstOrDefault(i => i.Name == name);

    /// <summary>Every secret whose name starts with <paramref name="prefix"/>; none when the store can't be opened.</summary>
    public IReadOnlyList<StoredSecret> List(string prefix = "")
    {
        try
        {
            lock (_lock)
            {
                return Load().Contents is { } contents
                    ? [.. contents.Items.Where(i => i.Name.StartsWith(prefix, StringComparison.Ordinal))]
                    : [];
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    /// <summary>Adds or replaces secrets and removes others (a null value), all in one write.</summary>
    /// <exception cref="AgentRefusal">The store is locked or damaged, so it's left as it is.</exception>
    /// <exception cref="AgentRefusal">A name is reserved (<see cref="ReservedPrefix"/>).</exception>
    public void Change(IReadOnlyDictionary<string, SecretPut?> changes) => Edit(items =>
    {
        foreach (var (name, put) in changes)
        {
            Set(items, name, put, reserved: false);
        }
    });

    /// <summary>
    /// <see cref="Change"/> for the agent's own reserved entries. Never called with a name from the control plane.
    /// </summary>
    internal void ChangeReserved(IReadOnlyDictionary<string, SecretPut?> changes) => Edit(items =>
    {
        foreach (var (name, put) in changes)
        {
            if (!IsReserved(name))
            {
                throw new ArgumentException("Only reserved names go through ChangeReserved.", nameof(changes));
            }

            Set(items, name, put, reserved: true);
        }
    });

    public void Put(string name, SecretPut put) => Change(new Dictionary<string, SecretPut?> { [name] = put });

    public void Remove(string name) => Change(new Dictionary<string, SecretPut?> { [name] = null });

    /// <summary>Makes the secrets under <paramref name="prefix"/> exactly <paramref name="puts"/> (names without it).</summary>
    public void Replace(string prefix, IReadOnlyDictionary<string, SecretPut> puts) => Replace(prefix, _ => puts);

    /// <summary>
    /// Makes the secrets under <paramref name="prefix"/> what <paramref name="next"/> gives for the ones there now, read
    /// in the same write, so a read that failed earlier can never drop a secret.
    /// </summary>
    public void Replace(string prefix, Func<IReadOnlyList<StoredSecret>, IReadOnlyDictionary<string, SecretPut>> next) => Edit(items =>
    {
        var under = items.Values.Where(i => i.Name.StartsWith(prefix, StringComparison.Ordinal)).ToList();
        var puts = next(under);
        // A short prefix ("" or "rig") never reaches the agent's own entries.
        foreach (var item in under.Where(i => !IsReserved(i.Name) && !puts.ContainsKey(i.Name[prefix.Length..])))
        {
            items.Remove(item.Name);
        }

        foreach (var (name, put) in puts)
        {
            Set(items, prefix + name, put, reserved: false);
        }
    });

    /// <summary>The store's file as it is now, and whether its key file is there, to put back with <see cref="Revert"/>.</summary>
    internal (string? Store, bool KeyExisted) Snapshot()
    {
        lock (_lock)
        {
            return (File.Exists(StorePath) ? File.ReadAllText(StorePath) : null, File.Exists(KeyPath));
        }
    }

    /// <summary>Puts the store back as <see cref="Snapshot"/> found it.</summary>
    internal void Revert((string? Store, bool KeyExisted) snapshot)
    {
        lock (_lock)
        {
            using var held = HoldLock();
            if (snapshot.Store is { } text)
            {
                KeyFiles.WriteOwnerOnly(StorePath, text);
                return;
            }

            File.Delete(StorePath);
            if (!snapshot.KeyExisted)
            {
                File.Delete(KeyPath);
            }
        }
    }

    /// <summary>The recovery key while it waits to be saved, else null. It's never written anywhere unencrypted.</summary>
    public string? PendingRecoveryKey()
    {
        lock (_lock)
        {
            return Load().Contents?.PendingRecoveryKey;
        }
    }

    /// <summary>
    /// Makes a new recovery key in place of the old one, which stops working at once. The data key is replaced too, so
    /// the old recovery key can't open the store as it is now even with an older copy of its wrap; an older backup still
    /// opens with it, with the secrets as they were then. The new key waits, encrypted inside the store, until an admin
    /// has saved it, like the first one.
    /// </summary>
    /// <returns>The new key.</returns>
    /// <exception cref="AgentRefusal">There's no store, or it's locked or damaged.</exception>
    public string ReplaceRecoveryKey()
    {
        lock (_lock)
        {
            using var held = HoldLock();
            var opened = Load(keepKey: true);
            try
            {
                if (opened is not { State: SecretStoreStates.Open, Envelope: { } envelope, DataKey: { } dataKey, Contents: { } contents })
                {
                    throw new AgentRefusal(opened.State == SecretStoreStates.None
                        ? "This host's agent hasn't stored any secrets yet, so it has no recovery key."
                        : "The agent's secret store isn't open, so its recovery key can't be replaced. Unlock it first.");
                }

                var machine = ReadKey() ?? throw new AgentRefusal("The agent's secret store key file went missing. Unlock the store first.");
                var recovery = RandomNumberGenerator.GetString(Alphabet, RecoveryLength);
                var kek = RecoveryKek(recovery, envelope.Id);
                var newKey = RandomNumberGenerator.GetBytes(KeyLength);
                try
                {
                    var next = envelope with
                    {
                        MachineKey = SealBox(machine, newKey, Aad(envelope.Id, "machine")),
                        RecoveryKey = SealBox(kek, newKey, Aad(envelope.Id, "recovery")),
                    };
                    WriteEnvelope(next with
                    {
                        Payload = SealPayload(newKey, next, contents with { PendingRecoveryKey = recovery, RecoveryKeySavedAt = null }),
                    });
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(kek);
                    CryptographicOperations.ZeroMemory(newKey);
                    CryptographicOperations.ZeroMemory(machine);
                }

                return recovery;
            }
            finally
            {
                if (opened.DataKey is { } key)
                {
                    CryptographicOperations.ZeroMemory(key);
                }
            }
        }
    }

    /// <summary>
    /// An admin saved the recovery key: the store forgets it. With <paramref name="shown"/> (its
    /// <see cref="StoreRecoveryArgs.KeyHash"/>), only if that's the key waiting, so a key replaced meanwhile isn't dropped unseen.
    /// False when none, or another one, was waiting.
    /// </summary>
    /// <exception cref="AgentRefusal">The store is locked or damaged.</exception>
    public bool ForgetRecoveryKey(string? shown = null)
    {
        var forgot = false;
        Edit(_ => { }, contents =>
        {
            forgot = contents.PendingRecoveryKey is { } pending && (shown is null || shown == StoreRecoveryArgs.KeyHash(FormatRecoveryKey(pending)));
            return forgot ? contents with { PendingRecoveryKey = null, RecoveryKeySavedAt = _time.GetUtcNow() } : contents;
        });
        return forgot;
    }

    /// <summary>
    /// Opens the store with its recovery key and gives it a new machine key, for a state folder restored without its
    /// key file, or on a new machine. Nothing changes if the store already opens.
    /// </summary>
    /// <returns>What was done, to show.</returns>
    /// <exception cref="AgentRefusal">There's no store, or the key doesn't open it.</exception>
    public string Restore(string recoveryKey)
    {
        lock (_lock)
        {
            using var held = HoldLock();
            var opened = Load();
            if (opened.State == SecretStoreStates.None)
            {
                throw new AgentRefusal($"There's no secret store in {FolderPath}. Restore the state folder first.");
            }

            if (opened.State == SecretStoreStates.Open)
            {
                return "The secret store already opens with its key file. Nothing to restore.";
            }

            var envelope = opened.Envelope ?? throw new AgentRefusal("The secret store's file is damaged, so it can't be restored.");
            if (envelope.RecoveryKey is null)
            {
                throw new AgentRefusal("This secret store has no recovery key.");
            }

            if (NormalizeRecoveryKey(recoveryKey) is not { } normal)
            {
                throw new AgentRefusal($"A recovery key is {RecoveryLength} letters and digits, in groups of 4.");
            }

            byte[] dataKey;
            var kek = RecoveryKek(normal, envelope.Id);
            try
            {
                dataKey = OpenBox(kek, envelope.RecoveryKey, Aad(envelope.Id, "recovery"));
            }
            catch (CryptographicException e)
            {
                throw new AgentRefusal("That recovery key doesn't open this secret store.", e);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kek);
            }

            try
            {
                if (!Readable(dataKey, envelope))
                {
                    throw new AgentRefusal("The recovery key fits, but the secret store's contents were changed or damaged.");
                }

                var machine = RandomNumberGenerator.GetBytes(KeyLength);
                try
                {
                    var rewrapped = envelope with { MachineKey = SealBox(machine, dataKey, Aad(envelope.Id, "machine")) };
                    WriteKey(machine);
                    WriteEnvelope(rewrapped);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(machine);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(dataKey);
            }

            return $"Restored. The secret store has a new key file at {KeyPath}; the recovery key still works.";
        }
    }

    /// <summary>A recovery key as typed, in its plain form: 52 characters of <see cref="Alphabet"/>, or null.</summary>
    internal static string? NormalizeRecoveryKey(string? typed)
    {
        var builder = new StringBuilder(RecoveryLength);
        foreach (var c in (typed ?? "").ToUpperInvariant())
        {
            if (c is '-' or ' ' or '\t')
            {
                continue;
            }

            var mapped = c switch { 'O' => '0', 'I' or 'L' => '1', _ => c };
            if (!Alphabet.Contains(mapped, StringComparison.Ordinal))
            {
                return null;
            }

            builder.Append(mapped);
        }

        return builder.Length == RecoveryLength ? builder.ToString() : null;
    }

    /// <summary>How a recovery key is shown: groups of 4.</summary>
    internal static string FormatRecoveryKey(string key) => string.Join('-', key.Chunk(4).Select(c => new string(c)));

    /// <summary>When the first certificate in a PEM text stops being valid, or null when there's none.</summary>
    internal static DateTimeOffset? CertificateExpiry(string pem)
    {
        var text = pem.AsSpan();
        while (PemEncoding.TryFind(text, out var fields))
        {
            if (text[fields.Label].SequenceEqual("CERTIFICATE"))
            {
                try
                {
                    using var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(text[fields.Base64Data].ToString()));
                    return new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
                }
                catch (Exception e) when (e is CryptographicException or FormatException)
                {
                    return null;
                }
            }

            text = text[fields.Location.End..];
        }

        return null;
    }

    private void Set(Dictionary<string, StoredSecret> items, string name, SecretPut? put, bool reserved)
    {
        if (!NameShape().IsMatch(name) || name.Contains("..", StringComparison.Ordinal))
        {
            throw new ArgumentException("Not a secret name the store keeps.", nameof(name));
        }

        if (IsReserved(name) && !reserved)
        {
            throw new AgentRefusal($"Secret names starting with {ReservedPrefix} are kept for the agent itself.");
        }

        if (put is null)
        {
            items.Remove(name);
            return;
        }

        var now = _time.GetUtcNow();
        var expires = put.Kind == SecretKinds.Certificate ? CertificateExpiry(put.Value) ?? put.ExpiresAt : put.ExpiresAt;
        items[name] = items.TryGetValue(name, out var old)
            ? old with
            {
                Kind = put.Kind, Value = put.Value, UpdatedAt = old.Value == put.Value ? old.UpdatedAt : now,
                ExpiresAt = expires, UsedBy = put.UsedBy, Origin = put.Origin,
            }
            : new StoredSecret(name, put.Kind, put.Value, now, now, expires, put.UsedBy, put.Origin);
    }

    // The in-process lock first, then the file lock between processes, so threads of one agent queue rather than spin.
    private void Edit(Action<Dictionary<string, StoredSecret>> edit, Func<Contents, Contents>? also = null)
    {
        lock (_lock)
        {
            using var held = HoldLock();
            var opened = Load(keepKey: true);
            try
            {
                if (opened.State is SecretStoreStates.Locked)
                {
                    throw new AgentRefusal(
                        "The agent's secret store is locked: its key file is missing or doesn't fit. Unlock it with the recovery key on the host's page in Rigging.");
                }

                if (opened.State is SecretStoreStates.Damaged)
                {
                    throw new AgentRefusal("The agent's secret store was changed or damaged, so it can't be opened. Restore the state folder from a backup.");
                }

                var contents = opened.Contents ?? new Contents([]);
                var items = contents.Items.ToDictionary(i => i.Name, StringComparer.Ordinal);
                edit(items);
                var next = (also ?? (c => c))(contents with { Items = [.. items.Values.OrderBy(i => i.Name, StringComparer.Ordinal)] });
                if (opened.State == SecretStoreStates.None)
                {
                    // The store is only made with its first secret.
                    if (next.Items.Count > 0)
                    {
                        Create(next);
                    }

                    return;
                }

                WriteEnvelope(opened.Envelope! with { Payload = SealPayload(opened.DataKey!, opened.Envelope!, next) });
            }
            finally
            {
                if (opened.DataKey is { } key)
                {
                    CryptographicOperations.ZeroMemory(key);
                }
            }
        }
    }

    private static bool Readable(byte[] dataKey, Envelope envelope)
    {
        try
        {
            var plain = OpenBox(dataKey, envelope.Payload, PayloadAad(envelope));
            try
            {
                return JsonSerializer.Deserialize<Contents>(plain, RiggingJson.Options)?.Items is not null;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
        catch (Exception e) when (e is CryptographicException or JsonException)
        {
            return false;
        }
    }

    // A new store: a data key, wrapped by the machine key (an existing key file is kept) and by a new recovery key,
    // which waits, encrypted inside the store, until an admin has seen and saved it.
    private void Create(Contents contents)
    {
        var id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var recovery = RandomNumberGenerator.GetString(Alphabet, RecoveryLength);
        var dataKey = RandomNumberGenerator.GetBytes(KeyLength);
        var kek = RecoveryKek(recovery, id);
        var machine = ReadKey();
        try
        {
            if (machine is null)
            {
                machine = RandomNumberGenerator.GetBytes(KeyLength);
                WriteKey(machine);
            }

            var envelope = new Envelope(
                Version, id, _time.GetUtcNow(),
                SealBox(machine, dataKey, Aad(id, "machine")),
                SealBox(kek, dataKey, Aad(id, "recovery")),
                "");
            WriteEnvelope(envelope with { Payload = SealPayload(dataKey, envelope, contents with { PendingRecoveryKey = recovery }) });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
            CryptographicOperations.ZeroMemory(kek);
            if (machine is not null)
            {
                CryptographicOperations.ZeroMemory(machine);
            }
        }
    }

    /// <summary>Reads and opens the store. The data key is only kept, for the caller to wipe, with <paramref name="keepKey"/>.</summary>
    private Opened Load(bool keepKey = false)
    {
        if (!File.Exists(StorePath))
        {
            return new(SecretStoreStates.None);
        }

        Envelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<Envelope>(File.ReadAllText(StorePath), RiggingJson.Options);
        }
        catch (JsonException)
        {
            envelope = null;
        }

        if (envelope is not { Version: Version, Id.Length: > 0, MachineKey.Length: > 0, Payload.Length: > 0 })
        {
            return new(SecretStoreStates.Damaged);
        }

        var machine = ReadKey();
        if (machine is null)
        {
            return new(SecretStoreStates.Locked, envelope);
        }

        byte[] dataKey;
        try
        {
            dataKey = OpenBox(machine, envelope.MachineKey, Aad(envelope.Id, "machine"));
        }
        catch (CryptographicException)
        {
            return new(SecretStoreStates.Locked, envelope);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(machine);
        }

        var handedOver = false;
        byte[]? plain = null;
        try
        {
            plain = OpenBox(dataKey, envelope.Payload, PayloadAad(envelope));
            var contents = JsonSerializer.Deserialize<Contents>(plain, RiggingJson.Options);
            if (contents?.Items is null)
            {
                return new(SecretStoreStates.Damaged, envelope);
            }

            handedOver = keepKey;
            return new(SecretStoreStates.Open, envelope, keepKey ? dataKey : null, contents);
        }
        catch (Exception e) when (e is CryptographicException or JsonException)
        {
            return new(SecretStoreStates.Damaged, envelope);
        }
        finally
        {
            if (plain is not null)
            {
                CryptographicOperations.ZeroMemory(plain);
            }

            if (!handedOver)
            {
                CryptographicOperations.ZeroMemory(dataKey);
            }
        }
    }

    private static string SealPayload(byte[] dataKey, Envelope envelope, Contents contents)
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(contents, RiggingJson.Options);
        try
        {
            return SealBox(dataKey, plain, PayloadAad(envelope));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    private static byte[] RecoveryKek(string normalKey, string id)
    {
        var secret = Encoding.ASCII.GetBytes(normalKey);
        try
        {
            return HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, KeyLength, Encoding.ASCII.GetBytes(id),
                Encoding.ASCII.GetBytes("rigging/secret-store/v1/recovery"));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    // The payload's tag also covers the rest of the envelope except the machine box (which restore rewraps), so a
    // changed or damaged recovery box shows the store as damaged when it opens, not on the day it's needed.
    private static byte[] PayloadAad(Envelope envelope) => Aad(envelope.Id,
        $"payload\n{envelope.Version}\n{envelope.CreatedAt.UtcTicks}\n"
        + Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(envelope.RecoveryKey ?? ""))));

    // What each box is for is part of its tag, so a box can't be moved to another place in the file or another store.
    private static byte[] Aad(string id, string purpose) => Encoding.ASCII.GetBytes($"rigging/secret-store/v1\n{id}\n{purpose}");

    private static string SealBox(byte[] key, byte[] plain, byte[] aad)
    {
        var box = new byte[NonceLength + plain.Length + TagLength];
        var nonce = box.AsSpan(0, NonceLength);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(key, TagLength);
        aes.Encrypt(nonce, plain, box.AsSpan(NonceLength, plain.Length), box.AsSpan(box.Length - TagLength), aad);
        return Convert.ToBase64String(box);
    }

    /// <exception cref="CryptographicException">It wasn't sealed with this key for this place, or it was changed.</exception>
    private static byte[] OpenBox(byte[] key, string sealedBox, byte[] aad)
    {
        byte[] box;
        try
        {
            box = Convert.FromBase64String(sealedBox);
        }
        catch (FormatException e)
        {
            throw new CryptographicException("Not a sealed box.", e);
        }

        if (box.Length < NonceLength + TagLength)
        {
            throw new CryptographicException("Not a sealed box.");
        }

        var plain = new byte[box.Length - NonceLength - TagLength];
        using var aes = new AesGcm(key, TagLength);
        aes.Decrypt(box.AsSpan(0, NonceLength), box.AsSpan(NonceLength, plain.Length), box.AsSpan(box.Length - TagLength), plain, aad);
        return plain;
    }

    private byte[]? ReadKey()
    {
        try
        {
            if (new FileInfo(KeyPath) is not { Exists: true, Length: <= 256 })
            {
                return null;
            }

            var key = Convert.FromBase64String(File.ReadAllText(KeyPath).Trim());
            return key.Length == KeyLength ? key : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or FormatException)
        {
            return null;
        }
    }

    private void WriteKey(byte[] key)
    {
        CreateFolder(Path.GetDirectoryName(KeyPath)!);
        KeyFiles.WriteOwnerOnly(KeyPath, Convert.ToBase64String(key) + "\n");
    }

    private void WriteEnvelope(Envelope envelope)
    {
        CreateFolder(FolderPath);
        KeyFiles.WriteOwnerOnly(StorePath, JsonSerializer.Serialize(envelope, RiggingJson.Options));
    }

    /// <summary>Creates a folder, owner-only on Unix.</summary>
    internal static void CreateFolder(string folder)
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(folder);
        }
        else
        {
            Directory.CreateDirectory(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    // Changes are also kept apart between processes: rigging-agent store restore can run while the agent does.
    private FileStream HoldLock()
    {
        CreateFolder(FolderPath);
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        var waited = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            try
            {
                return new FileStream(LockPath, options);
            }
            catch (IOException) when (waited.Elapsed < LockWait)
            {
                Thread.Sleep(50);
            }
            catch (IOException e)
            {
                throw new AgentRefusal("The agent's secret store is busy. Try again.", e);
            }
        }
    }

    [GeneratedRegex(@"^[a-z0-9][A-Za-z0-9._/-]{0,159}\z")]
    private static partial Regex NameShape();
}
