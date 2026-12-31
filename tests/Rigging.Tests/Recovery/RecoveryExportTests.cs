using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Contracts;
using Rigging.Tests.Engine;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Recovery;

namespace Rigging.Tests.Recovery;

public sealed class RecoveryExportTests
{
    private const string Passphrase = "correct horse battery staple";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // RFC 7914 section 12.
    [Theory]
    [InlineData("", "", 4, 1, 1, "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906")]
    [InlineData("password", "NaCl", 10, 8, 16, "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640")]
    [InlineData("pleaseletmein", "SodiumChloride", 14, 8, 1, "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887")]
    public void Scrypt_matches_the_published_vectors(string password, string salt, int logN, int r, int p, string expected) =>
        Assert.Equal(expected, Convert.ToHexStringLower(
            Scrypt.DeriveKey(Encoding.UTF8.GetBytes(password), Encoding.UTF8.GetBytes(salt), logN, r, p, 64)));

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(65536)]
    [InlineData(65537)]
    [InlineData(200_000)]
    public void What_is_encrypted_comes_back_with_the_passphrase(int size)
    {
        var plain = RandomNumberGenerator.GetBytes(size);
        var file = AgeFile.Encrypt(plain, Passphrase, workFactor: 10);
        Assert.Equal(plain, Open(file, Passphrase));
        Assert.ThrowsAny<CryptographicException>(() => Open(file, Passphrase + "x"));
        // A cut-off file doesn't open.
        Assert.ThrowsAny<Exception>(() => Open(file[..^1], Passphrase));
    }

    // The point of the format: the ordinary age tool opens it. CI installs age and expect; age only reads a passphrase
    // from a terminal, which expect gives it.
    [Fact]
    public async Task The_age_tool_opens_it()
    {
        if (Environment.GetEnvironmentVariable("RIGGING_AGE_TESTS") != "1")
        {
            Assert.Skip("Needs the age and expect tools (set RIGGING_AGE_TESTS=1).");
        }

        var folder = Directory.CreateTempSubdirectory("rigging-age-");
        try
        {
            var plain = RandomNumberGenerator.GetBytes(150_000);
            var (file, opened, script) = (Path.Combine(folder.FullName, "in.age"), Path.Combine(folder.FullName, "out"), Path.Combine(folder.FullName, "open.exp"));
            await File.WriteAllBytesAsync(file, AgeFile.Encrypt(plain, Passphrase), Ct);
            await File.WriteAllTextAsync(script,
                $"set timeout 120\nspawn age -d -o {opened} {file}\nexpect \"passphrase\"\nsend \"{Passphrase}\\r\"\nexpect eof\nexit [lindex [wait] 3]\n", Ct);
            using var run = Process.Start(new ProcessStartInfo("expect", [script]) { RedirectStandardOutput = true })!;
            var output = await run.StandardOutput.ReadToEndAsync(Ct);
            await run.WaitForExitAsync(Ct);
            Assert.True(run.ExitCode == 0, output);
            Assert.Equal(plain, await File.ReadAllBytesAsync(opened, Ct));
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task The_export_holds_blanked_compose_files_and_records_and_is_audited()
    {
        await using var h = await EngineHarness.StartAsync(stacks: true);
        var key = Path.Combine(h.StateDirectory, "arcane-key");
        await File.WriteAllTextAsync(key, h.Arcane.ApiKey, h.Ct);
        h.AgentEnvironment["RIGGING_ARCANE_URL"] = "http://192.168.1.10:3552";
        h.AgentEnvironment["RIGGING_ARCANE_API_KEY_FILE"] = key;
        h.Docker.Containers = () =>
        [
            FakeDocker.Container("who", "traefik/whoami:v1.10", project: "who", ports: [new("0.0.0.0", 8080, 80, "tcp")]),
            FakeDocker.Container("lonely", "nginx:alpine"),
        ];
        // Two projects with no containers: one Arcane has, one the agent adopted. A HomePort address with a key in it.
        h.Arcane.Projects = """{"success":true,"data":[{"id":"p1","name":"who","status":"running","serviceCount":1,"runningCount":1},{"id":"p2","name":"sleeper","status":"stopped","serviceCount":1,"runningCount":0}],"pagination":{"totalItems":2}}""";
        h.Projects!.Change(list => [.. list, new("gone", StackSources.Adopted, StackExecutors.Agent, DateTimeOffset.UnixEpoch, [new("/path/to/docker/gone/compose.yaml", "x")], [], [], [])]);
        await h.Get<InventoryRefresh>().RefreshNowAsync(h.HostId, h.Ct);
        var exports = h.Get<RecoveryExportService>();
        exports.WorkFactor = 10;

        Assert.Equal("Confirm it's you first.", (await exports.MakeAsync("not-a-session", Passphrase, EngineHarness.Admin, h.Ct)).Refused);
        var session = await StepUpSession.StartAsync(h);
        Assert.Contains("at least 12", (await exports.MakeAsync(session, "too short", EngineHarness.Admin, h.Ct)).Refused, StringComparison.Ordinal);

        var (export, refused) = await exports.MakeAsync(session, Passphrase, EngineHarness.Admin, h.Ct);
        Assert.Null(refused);
        Assert.EndsWith(".zip.age", export!.FileName, StringComparison.Ordinal);
        Assert.Equal((4, 2), (export.Apps, export.ComposeFiles));

        var files = Unzip(Open(export.Bytes, Passphrase));
        var compose = Assert.Single(files, f => f.Key.EndsWith("/who/compose.yaml", StringComparison.Ordinal)).Value;
        Assert.Contains("API_TOKEN=${RIGGING_BLANKED", compose, StringComparison.Ordinal);
        Assert.Equal("DB_PASSWORD=\nTZ=\n", Assert.Single(files, f => f.Key.EndsWith("/who/env.example", StringComparison.Ordinal)).Value);
        foreach (var text in files.Values)
        {
            Assert.DoesNotContain("abc123", text, StringComparison.Ordinal);
            Assert.DoesNotContain("hunter2", text, StringComparison.Ordinal);
            Assert.DoesNotContain("Europe/Paris", text, StringComparison.Ordinal);
            Assert.DoesNotContain(h.Arcane.ApiKey, text, StringComparison.Ordinal);
        }

        Assert.Contains(files.Keys, k => k.EndsWith("/sleeper/compose.yaml", StringComparison.Ordinal));
        Assert.Contains(export.Missing, m => m.StartsWith("gone on ", StringComparison.Ordinal) || m.StartsWith("gone ", StringComparison.Ordinal));
        Assert.Contains("### gone", files["inventory.md"], StringComparison.Ordinal);
        Assert.Contains("taken down", files["inventory.md"], StringComparison.Ordinal);
        Assert.Contains("What it can't rebuild", files["README.md"], StringComparison.Ordinal);
        Assert.Contains("traefik/whoami:v1.10", files["inventory.md"], StringComparison.Ordinal);
        Assert.Contains("port 0.0.0.0:8080 to 80/tcp", files["inventory.md"], StringComparison.Ordinal);
        Assert.Contains(export.Missing, m => m.StartsWith("lonely on ", StringComparison.Ordinal));
        Assert.Contains("\"rigging-recovery/1\"", files["records.json"], StringComparison.Ordinal);

        await using var scope = h.App.Services.CreateAsyncScope();
        var audit = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Audit.AsNoTracking()
            .Where(a => a.Action == RecoveryExportService.AuditAction).ToListAsync(h.Ct);
        var entry = Assert.Single(audit);
        Assert.Equal((EngineHarness.Admin.Name, EngineHarness.Admin.Address), (entry.Actor, entry.Address));
        Assert.DoesNotContain(Passphrase, entry.Details, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("../../etc", "-..-etc")]
    [InlineData("..", "unnamed")]
    [InlineData("a b/c\\d:e", "a-b-c-d-e")]
    public void A_name_cant_lead_out_of_its_folder_in_the_zip(string name, string safe) =>
        Assert.Equal(safe, RecoveryArchive.Safe(name));

    private static Dictionary<string, string> Unzip(byte[] zip)
    {
        using var archive = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read);
        return archive.Entries.ToDictionary(e => e.FullName, e =>
        {
            using var reader = new StreamReader(e.Open());
            return reader.ReadToEnd();
        });
    }

    // age-encryption.org/v1 with one scrypt recipient, read from the specification.
    private static byte[] Open(byte[] file, string passphrase)
    {
        var headerEnd = file.AsSpan().IndexOf("\n--- "u8);
        var bodyStart = headerEnd + 1 + file.AsSpan(headerEnd + 1).IndexOf((byte)'\n') + 1;
        var lines = Encoding.ASCII.GetString(file, 0, bodyStart).Split('\n');
        Assert.Equal("age-encryption.org/v1", lines[0]);
        var stanza = lines[1].Split(' ');
        Assert.Equal(("->", "scrypt"), (stanza[0], stanza[1]));
        static byte[] Decode(string text) => Convert.FromBase64String(text.PadRight((text.Length + 3) / 4 * 4, '='));
        var wrapKey = Scrypt.DeriveKey(Encoding.UTF8.GetBytes(passphrase),
            [.. "age-encryption.org/v1/scrypt"u8, .. Decode(stanza[2])], int.Parse(stanza[3], System.Globalization.CultureInfo.InvariantCulture), 8, 1, 32);
        var wrapped = Decode(lines[2]);
        var fileKey = new byte[16];
        using (var cipher = new ChaCha20Poly1305(wrapKey))
        {
            cipher.Decrypt(new byte[12], wrapped.AsSpan(0, 16), wrapped.AsSpan(16), fileKey);
        }

        var mac = HMACSHA256.HashData(HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey, 32, [], "header"u8.ToArray()),
            file.AsSpan(0, headerEnd + 4).ToArray());
        Assert.Equal(mac, Decode(lines[3]["--- ".Length..]));
        var body = file.AsSpan(bodyStart);
        using var payload = new ChaCha20Poly1305(HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey, 32, body[..16].ToArray(), "payload"u8.ToArray()));
        using var plain = new MemoryStream();
        var nonce = new byte[12];
        var at = 16;
        for (var i = 0; ; i++)
        {
            var take = Math.Min(65536 + 16, body.Length - at);
            var last = at + take == body.Length;
            var chunk = new byte[take - 16];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(3), (ulong)i);
            nonce[11] = (byte)(last ? 1 : 0);
            payload.Decrypt(nonce, body.Slice(at, take - 16), body.Slice(at + take - 16, 16), chunk);
            plain.Write(chunk);
            at += take;
            if (last)
            {
                return plain.ToArray();
            }
        }
    }
}
