using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Rigging.Web.Recovery;

/// <summary>
/// Encrypts to the age format with a passphrase (<see href="https://age-encryption.org/v1">age-encryption.org/v1</see>,
/// the scrypt recipient), so <c>age -d</c> opens it on any computer without Rigging. Only encrypting is here: Rigging
/// never needs to open one. The passphrase isn't kept, so a lost one can't be recovered.
/// </summary>
internal static class AgeFile
{
    /// <summary>
    /// 128 MB and a moment per guess, one below age's own default, since Rigging often runs on a small NAS. age accepts
    /// it as it is.
    /// </summary>
    public const int WorkFactor = 17;

    private const int ChunkSize = 64 * 1024;
    private const int TagSize = 16;

    public static byte[] Encrypt(ReadOnlySpan<byte> plain, string passphrase, int workFactor = WorkFactor)
    {
        ArgumentException.ThrowIfNullOrEmpty(passphrase);
        var fileKey = RandomNumberGenerator.GetBytes(16);
        var salt = RandomNumberGenerator.GetBytes(16);
        var password = Encoding.UTF8.GetBytes(passphrase);
        var wrapKey = Scrypt.DeriveKey(password, [.. "age-encryption.org/v1/scrypt"u8, .. salt], workFactor, 8, 1, 32);
        CryptographicOperations.ZeroMemory(password);

        var wrapped = new byte[fileKey.Length + TagSize];
        using (var wrap = new ChaCha20Poly1305(wrapKey))
        {
            wrap.Encrypt(new byte[12], fileKey, wrapped.AsSpan(0, fileKey.Length), wrapped.AsSpan(fileKey.Length));
        }

        CryptographicOperations.ZeroMemory(wrapKey);
        var header = $"age-encryption.org/v1\n-> scrypt {Base64(salt)} {workFactor}\n{Base64(wrapped)}\n---";
        var macKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey, 32, [], "header"u8.ToArray());
        var mac = HMACSHA256.HashData(macKey, Encoding.ASCII.GetBytes(header));

        var nonce = RandomNumberGenerator.GetBytes(16);
        var payloadKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey, 32, nonce, "payload"u8.ToArray());
        CryptographicOperations.ZeroMemory(fileKey);
        CryptographicOperations.ZeroMemory(macKey);

        using var output = new MemoryStream();
        output.Write(Encoding.ASCII.GetBytes($"{header} {Base64(mac)}\n"));
        output.Write(nonce);
        using var cipher = new ChaCha20Poly1305(payloadKey);
        CryptographicOperations.ZeroMemory(payloadKey);
        Span<byte> counter = stackalloc byte[12];
        var tag = new byte[TagSize];
        var sealedChunk = new byte[ChunkSize];
        var chunks = Math.Max(1, (plain.Length + ChunkSize - 1) / ChunkSize);
        for (var i = 0; i < chunks; i++)
        {
            var chunk = plain.Slice(i * ChunkSize, Math.Min(ChunkSize, plain.Length - (i * ChunkSize)));
            // STREAM: an 11-byte big-endian counter, then 1 on the last chunk, so a cut-off file doesn't open.
            counter.Clear();
            BinaryPrimitives.WriteUInt64BigEndian(counter[3..], (ulong)i);
            counter[11] = (byte)(i == chunks - 1 ? 1 : 0);
            cipher.Encrypt(counter, chunk, sealedChunk.AsSpan(0, chunk.Length), tag);
            output.Write(sealedChunk.AsSpan(0, chunk.Length));
            output.Write(tag);
        }

        return output.ToArray();
    }

    private static string Base64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=');
}
