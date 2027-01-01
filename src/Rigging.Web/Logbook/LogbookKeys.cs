using System.Buffers.Binary;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Rigging.Contracts.Channel;
using Rigging.Web.Data;

namespace Rigging.Web.Logbook;

/// <summary>
/// The keys Rigging signs Logbook events with (C5 §2.3): P-256, one file per key in
/// <c>&lt;data&gt;/keys/events/&lt;keyid&gt;.key</c> (PKCS#8, owner-only), a fresh one for every registration, and separate
/// from the agent channel's key. The private key never leaves Rigging.
/// </summary>
internal sealed class LogbookKeys(string directory)
{
    /// <summary>The signing tag of an event (C5 §2.3).</summary>
    public static ReadOnlySpan<byte> EventTag => "logbook/event/v1\n"u8;

    public static LogbookKeys ForDataPath(string dataPath) => new(Path.Combine(dataPath, "keys", "events"));

    /// <summary>Makes and saves a key; its public half as DER SubjectPublicKeyInfo.</summary>
    public (string KeyId, byte[] PublicKey) Create()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = key.ExportSubjectPublicKeyInfo();
        var id = KeyId(spki);
        DataSetup.OwnerOnlyDirectory(directory);
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        var pkcs8 = key.ExportPkcs8PrivateKey();
        try
        {
            using var file = new FileStream(PathOf(id), options);
            file.Write(pkcs8);
            file.Flush(flushToDisk: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }

        return (id, spki);
    }

    public bool Has(string? keyId) => IsKeyId(keyId) && File.Exists(PathOf(keyId!));

    /// <summary>
    /// The <c>Logbook-Signature</c> header for <paramref name="tag"/> followed by <paramref name="body"/>; null when the
    /// key's file is gone or unreadable (a restore without it), which only a new pairing fixes.
    /// </summary>
    public string? Sign(string? keyId, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> body)
    {
        if (!Has(keyId))
        {
            return null;
        }

        var signed = new byte[tag.Length + body.Length];
        tag.CopyTo(signed);
        body.CopyTo(signed.AsSpan(tag.Length));
        try
        {
            using var key = ECDsa.Create();
            var pkcs8 = File.ReadAllBytes(PathOf(keyId!));
            try
            {
                key.ImportPkcs8PrivateKey(pkcs8, out _);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }

            var signature = key.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return $"keyid=\"{keyId}\", sig=\"{Base64Url.EncodeToString(signature)}\"";
        }
        catch (Exception exception) when (exception is CryptographicException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Deletes every key but <paramref name="keep"/> (none: all of them).</summary>
    public void DeleteAllBut(string? keep)
    {
        if (!Directory.Exists(directory))
        {
            return;
        }

        foreach (var file in Directory.EnumerateFiles(directory, "*.key"))
        {
            if (!string.Equals(Path.GetFileNameWithoutExtension(file), keep, StringComparison.Ordinal))
            {
                File.Delete(file);
            }
        }
    }

    public static string KeyId(ReadOnlySpan<byte> spki) => Base64Url.EncodeToString(SHA256.HashData(spki).AsSpan(0, 16));

    /// <summary>
    /// The six words both sides show (C5 §5.3), from the same 256 words Rigging pairs its agents with.
    /// </summary>
    public static string PairingWords(string homeportId, string source, string sourceUrl, byte[] spki)
    {
        using var buffer = new MemoryStream();
        buffer.Write("logbook/pairing/v1\n"u8);
        Span<byte> length = stackalloc byte[4];
        foreach (var field in new[] { Encoding.ASCII.GetBytes(homeportId), Encoding.ASCII.GetBytes(source), Encoding.ASCII.GetBytes(sourceUrl), spki })
        {
            BinaryPrimitives.WriteUInt32BigEndian(length, (uint)field.Length);
            buffer.Write(length);
            buffer.Write(field);
        }

        var hash = SHA256.HashData(buffer.ToArray());
        return string.Join(' ', hash.Take(6).Select(b => Fingerprint.Words[b]));
    }

    // A key id names a file, and it can come from HomePort's answers, so only the exact form counts.
    private static bool IsKeyId(string? keyId) => keyId is { Length: 22 } && keyId.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private string PathOf(string keyId) => Path.Combine(directory, keyId + ".key");
}
