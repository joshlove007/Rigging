using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Rigging.Agent;
using Rigging.Agent.Secrets;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;

namespace Rigging.Tests.Secrets;

public sealed class SecretStoreTests : IDisposable
{
    private const string Value = "s3cret-value-0f7d2b";
    private static readonly SecretUse Use = new(SecretUses.Connection, "unifi-1a2b3c", "Office router");

    private readonly string _state = Path.Combine(AppContext.BaseDirectory, $"store-test-{Guid.NewGuid():N}");
    private readonly ManualTime _time = new();

    public void Dispose()
    {
        if (Directory.Exists(_state))
        {
            Directory.Delete(_state, recursive: true);
        }
    }

    private SecretStore Store(string? state = null) => new(state ?? _state, _time);

    [Fact]
    public void A_secret_comes_back_from_a_fresh_read_and_is_never_on_disk_in_the_clear()
    {
        Store().Put("connections/unifi-1a2b3c/apiKey", new(SecretKinds.ApiKey, Value, [Use], "https://10.0.0.1"));

        var again = Store();
        var item = again.Get("connections/unifi-1a2b3c/apiKey")!;
        Assert.Equal((Value, SecretKinds.ApiKey, "https://10.0.0.1"), (item.Value, item.Kind, item.Origin));
        Assert.Equal([Use], item.UsedBy);
        Assert.DoesNotContain(Value, item.ToString(), StringComparison.Ordinal);
        Assert.True(File.Exists(again.KeyPath));
        Assert.NotEqual(Path.GetDirectoryName(again.KeyPath), again.FolderPath);
        foreach (var file in Directory.EnumerateFiles(_state, "*", SearchOption.AllDirectories))
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotContain(Value, text, StringComparison.Ordinal);
            Assert.DoesNotContain("unifi-1a2b3c", text, StringComparison.Ordinal);
        }

        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(again.StorePath));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(again.KeyPath));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(again.FolderPath));
        }
    }

    [Fact]
    public void The_store_is_only_made_with_its_first_secret_and_updates_keep_when_it_was_made()
    {
        var store = Store();
        store.Remove("settings/dns-client-secret");
        store.Replace("connections/x/", new Dictionary<string, SecretPut>());
        Assert.False(store.Exists);
        Assert.Equal(SecretStoreStates.None, store.Info().State);

        store.Put("settings/dns-client-secret", new(SecretKinds.ClientSecret, "one", []));
        var made = store.Get("settings/dns-client-secret")!;
        _time.Advance(TimeSpan.FromHours(1));
        store.Put("settings/dns-client-secret", new(SecretKinds.ClientSecret, "one", [Use]));
        Assert.Equal(made.UpdatedAt, store.Get("settings/dns-client-secret")!.UpdatedAt);
        store.Put("settings/dns-client-secret", new(SecretKinds.ClientSecret, "two", [Use]));

        var item = store.Get("settings/dns-client-secret")!;
        Assert.Equal(("two", made.CreatedAt, made.CreatedAt + TimeSpan.FromHours(1)), (item.Value, item.CreatedAt, item.UpdatedAt));
        store.Replace("connections/a/", new Dictionary<string, SecretPut> { ["apiKey"] = new(SecretKinds.ApiKey, "k", []) });
        store.Replace("connections/a/", new Dictionary<string, SecretPut> { ["token"] = new(SecretKinds.Token, "t", []) });
        Assert.Equal(["connections/a/token", "settings/dns-client-secret"], store.Info().Items.Select(i => i.Name));
    }

    [Fact]
    public void Any_change_to_the_file_is_caught_and_the_store_is_never_overwritten()
    {
        Store().Put("settings/arcane-api-key", new(SecretKinds.ApiKey, Value, []));
        var path = Store().StorePath;
        var original = File.ReadAllText(path);
        var envelope = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(original)!;

        string With(string field, string value)
        {
            var copy = new Dictionary<string, JsonElement>(envelope) { [field] = JsonSerializer.SerializeToElement(value) };
            return JsonSerializer.Serialize(copy);
        }

        string Flip(string box)
        {
            var bytes = Convert.FromBase64String(box);
            bytes[^5] ^= 1;
            return Convert.ToBase64String(bytes);
        }

        foreach (var (tampered, state) in new[]
        {
            (With("payload", Flip(envelope["payload"].GetString()!)), SecretStoreStates.Damaged),
            (With("id", "0000"), SecretStoreStates.Locked),
            (With("machineKey", Flip(envelope["machineKey"].GetString()!)), SecretStoreStates.Locked),
            (With("payload", envelope["recoveryKey"].GetString()!), SecretStoreStates.Damaged),
            (With("recoveryKey", Flip(envelope["recoveryKey"].GetString()!)), SecretStoreStates.Damaged),
            (With("createdAt", "2020-01-01T00:00:00+00:00"), SecretStoreStates.Damaged),
            ("{ not json", SecretStoreStates.Damaged),
        })
        {
            File.WriteAllText(path, tampered);
            var store = Store();

            Assert.Equal(state, store.Info().State);
            Assert.Null(store.Get("settings/arcane-api-key"));
            Assert.Throws<AgentRefusal>(() => store.Put("settings/arcane-api-key", new(SecretKinds.ApiKey, "replacement", [])));
            Assert.Equal(tampered, File.ReadAllText(path));
        }

        File.WriteAllText(path, original);
        Assert.Equal(Value, Store().Get("settings/arcane-api-key")!.Value);
    }

    [Fact]
    public void Without_its_key_file_the_store_is_locked_and_the_recovery_key_restores_it_on_a_new_machine()
    {
        var store = Store();
        store.Put("connections/duck-1/token", new(SecretKinds.Token, Value, [Use]));
        var recovery = SecretStore.FormatRecoveryKey(store.PendingRecoveryKey()!);
        Assert.True(store.ForgetRecoveryKey());
        Assert.Null(store.PendingRecoveryKey());

        // A backup of the state folder without the key file, restored somewhere else.
        var restored = _state + "-restored";
        try
        {
            CopyFolder(_state, restored);
            File.Delete(Path.Combine(restored, SecretStore.KeyFileName));
            var moved = Store(restored);
            Assert.Equal(SecretStoreStates.Locked, moved.Info().State);
            Assert.Throws<AgentRefusal>(() => moved.Put("connections/duck-1/token", new(SecretKinds.Token, "x", [])));

            Assert.Throws<AgentRefusal>(() => moved.Restore("not a key"));
            var wrong = SecretStore.FormatRecoveryKey(new string('0', 52));
            Assert.Throws<AgentRefusal>(() => moved.Restore(wrong));
            Assert.Contains("Restored", moved.Restore(recovery.ToLowerInvariant().Replace('0', 'o')), StringComparison.Ordinal);

            var opened = Store(restored);
            Assert.Equal(SecretStoreStates.Open, opened.Info().State);
            Assert.Equal(Value, opened.Get("connections/duck-1/token")!.Value);
            Assert.Contains("Nothing to restore", opened.Restore(recovery), StringComparison.Ordinal);

            // The recovery key keeps working after a restore, and a wrong key file is just replaced.
            File.WriteAllText(opened.KeyPath, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
            Assert.Equal(SecretStoreStates.Locked, Store(restored).Info().State);
            Store(restored).Restore(recovery);
            Assert.Equal(Value, Store(restored).Get("connections/duck-1/token")!.Value);
        }
        finally
        {
            Directory.Delete(restored, recursive: true);
        }
    }

    [Fact]
    public void Recovery_keys_are_read_back_however_they_were_typed()
    {
        var key = new string('7', 48) + "ABCD";
        Assert.Equal(key, SecretStore.NormalizeRecoveryKey(SecretStore.FormatRecoveryKey(key).ToLowerInvariant()));
        Assert.Equal(13, SecretStore.FormatRecoveryKey(key).Split('-').Length);
        Assert.Equal("0" + new string('1', 51), SecretStore.NormalizeRecoveryKey("o" + new string('l', 25) + " " + new string('I', 26)));
        Assert.Null(SecretStore.NormalizeRecoveryKey(key[..51]));
        Assert.Null(SecretStore.NormalizeRecoveryKey(key[..51] + "U"));
    }

    [Fact]
    public void A_certificate_reports_when_it_expires()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=photos.example.com", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var notAfter = new DateTimeOffset(2027, 3, 1, 12, 0, 0, TimeSpan.Zero);
        using var certificate = request.CreateSelfSigned(notAfter.AddDays(-90), notAfter);
        var pem = certificate.ExportCertificatePem() + "\n" + rsa.ExportPkcs8PrivateKeyPem();

        Store().Put("certificates/photos", new(SecretKinds.Certificate, pem, []));

        Assert.Equal(notAfter, Store().Info().Items.Single().ExpiresAt);
        Assert.Null(SecretStore.CertificateExpiry("-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----"));
        Assert.Null(SecretStore.CertificateExpiry("plain text"));
    }

    [Fact]
    public void Reported_metadata_never_holds_a_value()
    {
        var store = Store();
        var values = new[] { Value, "an-api-key-71c3", "pass word with spaces", "dG9rZW4tdmFsdWU=" };
        store.Change(new Dictionary<string, SecretPut?>
        {
            ["connections/a/apiKey"] = new(SecretKinds.ApiKey, values[0], [Use], "https://10.0.0.1"),
            ["connections/a/password"] = new(SecretKinds.Password, values[1], [Use]),
            ["settings/dns-client-secret"] = new(SecretKinds.ClientSecret, values[2], []),
            ["settings/arcane-api-key"] = new(SecretKinds.ApiKey, values[3], [], "http://arcane.test:3552"),
        });
        var pending = store.PendingRecoveryKey()!;

        var snapshot = new InventorySnapshot(_time.GetUtcNow(), [], null, new StoreOperations(store, "h1", "unused").Info());
        var json = JsonSerializer.Serialize(snapshot, RiggingJson.Options);
        var cli = new StringWriter();
        StoreCommands.Run(["status", "--state", _state], TextReader.Null, cli, TextWriter.Null);

        Assert.Equal(4, snapshot.Secrets!.Items.Count);
        Assert.True(snapshot.Secrets.RecoveryKeyPending);
        foreach (var text in new[] { json, cli.ToString() })
        {
            foreach (var value in values.Append(pending).Append(SecretStore.FormatRecoveryKey(pending)))
            {
                Assert.DoesNotContain(value, text, StringComparison.Ordinal);
            }

            Assert.DoesNotContain("10.0.0.1", text, StringComparison.Ordinal);
            Assert.DoesNotContain("arcane.test", text, StringComparison.Ordinal);
        }

        // There's no field a value could go in.
        Assert.DoesNotContain(typeof(SecretItemInfo).GetProperties(), p => p.Name is "Value" or "Origin");
        var read = JsonSerializer.Deserialize<InventorySnapshot>(json, RiggingJson.Options)!;
        Assert.Equal(JsonSerializer.Serialize(snapshot.Secrets, RiggingJson.Options), JsonSerializer.Serialize(read.Secrets, RiggingJson.Options));
    }

    [Fact]
    public void An_older_agents_inventory_without_the_field_still_reads()
    {
        var old = """{"at":"2026-12-30T10:00:00+00:00","containers":[]}""";
        Assert.Null(JsonSerializer.Deserialize<InventorySnapshot>(old, RiggingJson.Options)!.Secrets);
        var newer = """{"at":"2026-12-30T10:00:00+00:00","containers":[],"secrets":{"state":"sealed-v2","recoveryKeyPending":false,"items":[{"name":"x","kind":"sshKey","createdAt":"2026-12-30T10:00:00+00:00","updatedAt":"2026-12-30T10:00:00+00:00","usedBy":[]}]}}""";
        var read = JsonSerializer.Deserialize<InventorySnapshot>(newer, RiggingJson.Options)!.Secrets!;
        Assert.Equal(("sealed-v2", "sshKey"), (read.State, read.Items.Single().Kind));
    }

    [Fact]
    public void The_recovery_key_is_handed_over_sealed_until_it_is_saved()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        var store = Store();
        var ops = new StoreOperations(store, "h1", "unused");
        using var receiver = X25519DiffieHellman.GenerateKey();
        var receiverKey = Convert.ToBase64String(receiver.ExportSubjectPublicKeyInfo());
        Assert.False(ops.Recovery(new(receiverKey)).Ok);

        store.Put("settings/dns-client-secret", new(SecretKinds.ClientSecret, Value, []));
        var shown = ops.Recovery(new(receiverKey));
        var again = ops.Recovery(new(receiverKey));

        Assert.True(shown.Ok, shown.Message);
        Assert.DoesNotContain(shown.SealedKey!, shown.ToString(), StringComparison.Ordinal);
        var key = SealedSecrets.Open(receiver.ExportPkcs8PrivateKeyPem(), shown.SealedKey!, StoreRecoveryArgs.SecretContext("h1"));
        Assert.Equal(SecretStore.FormatRecoveryKey(store.PendingRecoveryKey()!), key);
        Assert.ThrowsAny<CryptographicException>(() =>
            SealedSecrets.Open(receiver.ExportPkcs8PrivateKeyPem(), shown.SealedKey!, StoreRecoveryArgs.SecretContext("h2")));
        Assert.True(again.Ok);
        Assert.False(ops.Recovery(new("not a key")).Ok);

        Assert.True(ops.Recovery(new(Saved: true)).Ok);
        Assert.False(store.Info().RecoveryKeyPending);
        Assert.NotNull(store.Info().RecoveryKeySavedAt);
        Assert.False(ops.Recovery(new(receiverKey)).Ok);
        Assert.Contains("Nothing to restore", store.Restore(key), StringComparison.Ordinal);
    }

    [Fact]
    public void A_locked_store_is_unlocked_with_a_recovery_key_sealed_to_the_agent()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        using var agentKey = X25519DiffieHellman.GenerateKey();
        var sealingKeyPath = Path.Combine(_state, "agent-sealing.key");
        var store = Store();
        store.Put("settings/dns-client-secret", new(SecretKinds.ClientSecret, Value, []));
        File.WriteAllText(sealingKeyPath, agentKey.ExportPkcs8PrivateKeyPem());
        var recovery = SecretStore.FormatRecoveryKey(store.PendingRecoveryKey()!);
        File.Delete(store.KeyPath);
        var ops = new StoreOperations(store, "h1", sealingKeyPath);
        var publicKey = Convert.ToBase64String(agentKey.ExportSubjectPublicKeyInfo());

        var forOtherHost = ops.Recovery(new(SealedRecoveryKey: SealedSecrets.Seal(publicKey, recovery, StoreRecoveryArgs.UnlockContext("h2"))));
        var asShown = ops.Recovery(new(SealedRecoveryKey: SealedSecrets.Seal(publicKey, recovery, StoreRecoveryArgs.SecretContext("h1"))));
        var wrong = ops.Recovery(new(SealedRecoveryKey: SealedSecrets.Seal(publicKey, new string('0', 52), StoreRecoveryArgs.UnlockContext("h1"))));
        Assert.Equal(SecretStoreStates.Locked, store.Info().State);
        var unlocked = ops.Recovery(new(SealedRecoveryKey: SealedSecrets.Seal(publicKey, recovery, StoreRecoveryArgs.UnlockContext("h1"))));

        Assert.False(forOtherHost.Ok);
        Assert.False(asShown.Ok);
        Assert.False(wrong.Ok);
        Assert.True(unlocked.Ok, unlocked.Message);
        Assert.Equal(Value, store.Get("settings/dns-client-secret")!.Value);
    }

    [Fact]
    public void Revert_puts_the_store_back_as_it_was()
    {
        var store = Store();
        var empty = store.Snapshot();
        store.Put("settings/a", new(SecretKinds.Other, "one", []));
        var once = store.Snapshot();
        store.Put("settings/b", new(SecretKinds.Other, "two", []));

        store.Revert(once);
        Assert.Equal(["settings/a"], store.Info().Items.Select(i => i.Name));
        store.Revert(empty);
        Assert.False(store.Exists);
        Assert.False(File.Exists(store.KeyPath));
    }

    [Fact]
    public void Replacing_the_recovery_key_makes_the_old_one_stop_working()
    {
        var store = Store();
        Assert.Throws<AgentRefusal>(() => store.ReplaceRecoveryKey());
        store.Put("connections/duck-1/token", new(SecretKinds.Token, Value, [Use]));
        var old = store.PendingRecoveryKey()!;
        store.ForgetRecoveryKey();
        var oldEnvelope = Envelope(store);

        var replaced = store.ReplaceRecoveryKey();

        Assert.NotEqual(old, replaced);
        Assert.Equal(replaced, store.PendingRecoveryKey());
        Assert.True(store.Info().RecoveryKeyPending);
        Assert.Null(store.Info().RecoveryKeySavedAt);
        Assert.Equal(Value, store.Get("connections/duck-1/token")!.Value);

        // The data key changed too: the old key and an older copy of its wrap can't open the store as it is now.
        Assert.NotEqual(oldEnvelope["machineKey"].GetString(), Envelope(store)["machineKey"].GetString());
        var mixed = Envelope(store);
        mixed["recoveryKey"] = oldEnvelope["recoveryKey"];
        File.Delete(store.KeyPath);
        var live = File.ReadAllText(store.StorePath);
        File.WriteAllText(store.StorePath, JsonSerializer.Serialize(mixed));
        Assert.Throws<AgentRefusal>(() => store.Restore(old));
        File.WriteAllText(store.StorePath, live);
        Assert.Throws<AgentRefusal>(() => store.ReplaceRecoveryKey());
        Assert.Throws<AgentRefusal>(() => store.Restore(old));
        Store().Restore(replaced);
        Assert.Equal(Value, Store().Get("connections/duck-1/token")!.Value);
    }

    [Fact]
    public void A_replaced_recovery_key_is_handed_over_sealed()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        var store = Store();
        store.Put("settings/dns-client-secret", new(SecretKinds.ClientSecret, Value, []));
        var old = SecretStore.FormatRecoveryKey(store.PendingRecoveryKey()!);
        using var receiver = X25519DiffieHellman.GenerateKey();
        var ops = new StoreOperations(store, "h1", "unused");

        var result = ops.Recovery(new(Convert.ToBase64String(receiver.ExportSubjectPublicKeyInfo()), Replace: true));

        Assert.True(result.Ok, result.Message);
        var key = SealedSecrets.Open(receiver.ExportPkcs8PrivateKeyPem(), result.SealedKey!, StoreRecoveryArgs.SecretContext("h1"));
        Assert.NotEqual(old, key);
        Assert.Equal(SecretStore.FormatRecoveryKey(store.PendingRecoveryKey()!), key);
    }

    private static Dictionary<string, JsonElement> Envelope(SecretStore store) =>
        JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(File.ReadAllText(store.StorePath))!;

    [Fact]
    public void Saying_a_key_was_saved_forgets_only_the_key_that_was_shown()
    {
        var store = Store();
        store.Put("settings/a", new(SecretKinds.Other, "x", []));
        var first = SecretStore.FormatRecoveryKey(store.PendingRecoveryKey()!);
        var second = SecretStore.FormatRecoveryKey(store.ReplaceRecoveryKey());

        Assert.False(store.ForgetRecoveryKey(StoreRecoveryArgs.KeyHash(first)));
        Assert.True(store.Info().RecoveryKeyPending);
        Assert.True(store.ForgetRecoveryKey(StoreRecoveryArgs.KeyHash(second)));
        Assert.False(store.Info().RecoveryKeyPending);
    }

    private static void CopyFolder(string from, string to)
    {
        foreach (var file in Directory.EnumerateFiles(from, "*", SearchOption.AllDirectories))
        {
            var target = Path.Combine(to, Path.GetRelativePath(from, file));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target);
        }
    }
}
