using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Rigging.Web.Logbook;

namespace Rigging.Tests.Logbook;

/// <summary>
/// HomePort's Logbook vectors (its docs/vectors/events-v1.json), copied unchanged from HomePort commit
/// 94f19034dbda23ce06edda5055738982ab72c3dc: Rigging's parser, signatures, key ids and pairing words must agree with the
/// intake they're written for.
/// </summary>
public sealed class LogbookVectorTests
{
    private const string FileHash = "964adcb9bfe1e8de8e6194fb6c354e35bb595598a19624465ceb54819b619979";

    private static byte[] FileBytes() =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", "homeport-logbook-events-v1.json"));

    private static JsonDocument Vectors() => JsonDocument.Parse(FileBytes());

    private static string Text(JsonElement element, string name) => element.GetProperty(name).GetString()!;

    [Fact]
    public void The_copy_is_HomePorts_file_unchanged() =>
        Assert.Equal(FileHash, Convert.ToHexStringLower(SHA256.HashData(FileBytes())));

    [Fact]
    public void Riggings_parser_accepts_exactly_what_HomePorts_does()
    {
        using var vectors = Vectors();
        var tokens = vectors.RootElement.GetProperty("tokens").EnumerateArray()
            .ToDictionary(t => Text(t, "name"), t => Text(t, "owner"), StringComparer.Ordinal);
        var run = 0;
        var wrong = new List<string>();
        foreach (var testCase in vectors.RootElement.GetProperty("cases").EnumerateArray())
        {
            foreach (var request in testCase.GetProperty("requests").EnumerateArray())
            {
                if (!request.GetProperty("parserCase").GetBoolean())
                {
                    continue;
                }

                run++;
                var owner = tokens[Text(request, "token")];
                var body = Convert.FromBase64String(Text(request, "body"));
                var expected = request.GetProperty("expect").GetProperty("status").GetInt32() is >= 200 and < 300;
                if ((LogbookParser.Parse(body, owner) is not null) != expected)
                {
                    wrong.Add($"{Text(testCase, "name")}: expected {(expected ? "accepted" : "refused")}");
                }
            }
        }

        Assert.True(run >= 80, $"Only {run} parser cases ran.");
        Assert.Empty(wrong);
    }

    [Fact]
    public void Signatures_and_key_ids_match_the_test_keys()
    {
        using var vectors = Vectors();
        var directory = Directory.CreateTempSubdirectory("rigging-logbook-");
        try
        {
            var signer = new LogbookKeys(directory.FullName);
            var body = Encoding.UTF8.GetBytes("{\"example\":1}");
            foreach (var key in vectors.RootElement.GetProperty("keys").EnumerateArray())
            {
                var spki = Convert.FromBase64String(Text(key, "spki"));
                var keyId = Text(key, "keyId");
                Assert.Equal(keyId, LogbookKeys.KeyId(spki));
                File.WriteAllBytes(Path.Combine(directory.FullName, keyId + ".key"), Convert.FromBase64String(Text(key, "pkcs8")));

                var header = signer.Sign(keyId, LogbookKeys.EventTag, body);

                Assert.NotNull(header);
                var parts = header.Split('"');
                Assert.Equal(["keyid=", keyId, ", sig="], parts[..3]);
                using var verify = ECDsa.Create();
                verify.ImportSubjectPublicKeyInfo(spki, out _);
                var signed = Encoding.UTF8.GetBytes("logbook/event/v1\n" + "{\"example\":1}");
                var signature = Base64Url.DecodeFromChars(parts[3]);
                Assert.True(verify.VerifyData(signed, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            }
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void Pairing_words_match()
    {
        using var vectors = Vectors();
        var homeport = Text(vectors.RootElement, "homeportId");
        var keys = vectors.RootElement.GetProperty("keys").EnumerateArray().ToDictionary(k => Text(k, "name"), k => Text(k, "spki"), StringComparer.Ordinal);
        var count = 0;
        foreach (var registration in vectors.RootElement.GetProperty("registrations").EnumerateArray())
        {
            count++;
            Assert.Equal(Text(registration, "words"), LogbookKeys.PairingWords(homeport, Text(registration, "source"),
                Text(registration, "sourceUrl"), 
                // The words are of the key that was registered: the draining one after a rotation.
                Convert.FromBase64String(keys[registration.GetProperty("drainingKey").GetString() ?? Text(registration, "currentKey")])));
            Assert.True(LogbookClient.IsCanonicalUrl(Text(registration, "sourceUrl")));
        }

        Assert.True(count >= 2);
    }

    [Fact]
    public void Links_and_untrusted_text_follow_the_same_rules()
    {
        using var vectors = Vectors();
        foreach (var link in vectors.RootElement.GetProperty("links").EnumerateArray())
        {
            var path = Text(link, "link");
            if (link.GetProperty("href").ValueKind == JsonValueKind.String)
            {
                Assert.True(LogbookParser.IsLink(path), path);
            }
            // HomePort also drops a link whose query looks secret; Rigging's links have no query at all.
            else if (!path.Contains('?', StringComparison.Ordinal) && !path.Contains('#', StringComparison.Ordinal))
            {
                Assert.False(LogbookParser.IsLink(path), path);
            }
        }

        foreach (var untrusted in vectors.RootElement.GetProperty("untrusted").EnumerateArray())
        {
            var text = Text(untrusted, "text");
            Assert.Equal(untrusted.GetProperty("ok").GetBoolean(),
                text.EnumerateRunes().Count() is >= 1 and <= 128 && LogbookParser.IsPlain(text));
        }
    }
}
