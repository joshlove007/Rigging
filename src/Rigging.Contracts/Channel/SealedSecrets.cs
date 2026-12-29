using System.Security.Cryptography;
using System.Text;

namespace Rigging.Contracts.Channel;

/// <summary>
/// A secret encrypted to an agent's X25519 sealing key (pinned at pairing), so a proxy that ends TLS can't read it off
/// the channel: an ephemeral X25519 exchange, HKDF-SHA256 and AES-256-GCM. The context (host and setting) is part of
/// the key, so a sealed value only opens for what it was made for.
/// </summary>
public static class SealedSecrets
{
    private const int KeyLength = 44;
    private const int NonceLength = 12;
    private const int TagLength = 16;

    public static bool IsSupported => X25519DiffieHellman.IsSupported;

    public static string Seal(string recipientPublicKey, string secret, string context)
    {
        using var recipient = X25519DiffieHellman.ImportSubjectPublicKeyInfo(Convert.FromBase64String(recipientPublicKey));
        using var ephemeral = X25519DiffieHellman.GenerateKey();
        var ephemeralPublic = ephemeral.ExportSubjectPublicKeyInfo();
        var key = Key(ephemeral.DeriveRawSecretAgreement(recipient), ephemeralPublic, recipient.ExportSubjectPublicKeyInfo(), context);
        var plain = Encoding.UTF8.GetBytes(secret);
        var box = new byte[KeyLength + NonceLength + plain.Length + TagLength];
        ephemeralPublic.CopyTo(box, 0);
        var nonce = box.AsSpan(KeyLength, NonceLength);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(key, TagLength);
        aes.Encrypt(nonce, plain, box.AsSpan(KeyLength + NonceLength, plain.Length), box.AsSpan(box.Length - TagLength));
        return Convert.ToBase64String(box);
    }

    /// <exception cref="CryptographicException">It wasn't sealed for this key and context.</exception>
    public static string Open(string privateKeyPem, string sealedSecret, string context)
    {
        using var recipient = X25519DiffieHellman.ImportFromPem(privateKeyPem);
        byte[] box;
        try
        {
            box = Convert.FromBase64String(sealedSecret);
        }
        catch (FormatException e)
        {
            throw new CryptographicException("Not a sealed secret.", e);
        }

        if (box.Length < KeyLength + NonceLength + TagLength)
        {
            throw new CryptographicException("Not a sealed secret.");
        }

        var ephemeralPublic = box[..KeyLength];
        using var ephemeral = X25519DiffieHellman.ImportSubjectPublicKeyInfo(ephemeralPublic);
        var key = Key(recipient.DeriveRawSecretAgreement(ephemeral), ephemeralPublic, recipient.ExportSubjectPublicKeyInfo(), context);
        var plain = new byte[box.Length - KeyLength - NonceLength - TagLength];
        using var aes = new AesGcm(key, TagLength);
        aes.Decrypt(box.AsSpan(KeyLength, NonceLength), box.AsSpan(KeyLength + NonceLength, plain.Length),
            box.AsSpan(box.Length - TagLength), plain);
        return Encoding.UTF8.GetString(plain);
    }

    private static byte[] Key(byte[] shared, byte[] ephemeralPublic, byte[] recipientPublic, string context) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 32, [.. ephemeralPublic, .. recipientPublic],
            Encoding.UTF8.GetBytes("rigging/sealed/v1\n" + context));
}
