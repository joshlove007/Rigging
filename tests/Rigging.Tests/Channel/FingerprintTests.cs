using Rigging.Contracts.Channel;

namespace Rigging.Tests.Channel;

public sealed class FingerprintTests
{
    private static string NewKey()
    {
        using var key = SigningKey.Create();
        return key.PublicKey;
    }

    private static string NewSealingKey()
    {
        using var key = System.Security.Cryptography.X25519DiffieHellman.GenerateKey();
        return Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void Six_words_that_change_when_any_input_changes()
    {
        var (controlPlane, agent, sealing) = (NewKey(), NewKey(), NewSealingKey());
        var words = Fingerprint.Compute(controlPlane, agent, sealing, "host1");

        Assert.Equal(6, words.Split(' ').Length);
        Assert.Equal(words, Fingerprint.Compute(controlPlane, agent, sealing, "host1"));
        Assert.NotEqual(words, Fingerprint.Compute(NewKey(), agent, sealing, "host1"));
        Assert.NotEqual(words, Fingerprint.Compute(controlPlane, NewKey(), sealing, "host1"));
        Assert.NotEqual(words, Fingerprint.Compute(controlPlane, agent, NewSealingKey(), "host1"));
        Assert.NotEqual(words, Fingerprint.Compute(controlPlane, agent, null, "host1"));
        Assert.NotEqual(words, Fingerprint.Compute(controlPlane, agent, sealing, "host2"));
        Assert.NotEqual(words, Fingerprint.Compute(agent, controlPlane, sealing, "host1"));
    }
}
