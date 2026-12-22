using System.Buffers.Text;
using System.Security.Cryptography;

namespace Rigging.Contracts.Channel;

/// <summary>
/// A private signing key for the channel. .NET has no Ed25519 yet, so this is ECDSA P-256 with SHA-256 and IEEE P1363
/// signatures. The public half travels as SubjectPublicKeyInfo, base64.
/// </summary>
public sealed class SigningKey : IDisposable
{
    private readonly ECDsa _key;
    private readonly Lock _lock = new();

    private SigningKey(ECDsa key)
    {
        _key = key;
        PublicKey = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
    }

    /// <summary>SubjectPublicKeyInfo, base64.</summary>
    public string PublicKey { get; }

    public static SigningKey Create() => new(ECDsa.Create(ECCurve.NamedCurves.nistP256));

    public static SigningKey FromPem(string pem)
    {
        var key = ECDsa.Create();
        try
        {
            key.ImportFromPem(pem);
            if (!PeerKey.IsP256(key))
            {
                throw new CryptographicException("The key isn't a P-256 key.");
            }

            return new SigningKey(key);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>Loads the key at <paramref name="path"/>, or creates it (owner-only) when there's none.</summary>
    public static SigningKey LoadOrCreate(string path)
    {
        if (File.Exists(path))
        {
            return FromPem(File.ReadAllText(path));
        }

        var key = Create();
        KeyFiles.WriteOwnerOnly(path, key.ExportPkcs8Pem());
        return key;
    }

    /// <summary>PKCS#8, PEM. Only for writing to an owner-only file.</summary>
    public string ExportPkcs8Pem()
    {
        lock (_lock)
        {
            return _key.ExportPkcs8PrivateKeyPem();
        }
    }

    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        lock (_lock)
        {
            return _key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
    }

    public void Dispose() => _key.Dispose();
}

/// <summary>The other side's pinned public signing key.</summary>
public sealed class PeerKey : IDisposable
{
    private readonly ECDsa _key;
    private readonly Lock _lock = new();

    private PeerKey(ECDsa key) => _key = key;

    /// <summary>
    /// Imports a SubjectPublicKeyInfo (base64) strictly: canonical base64, a P-256 key, nothing left over, and the
    /// same bytes when exported again.
    /// </summary>
    public static bool TryImport(string? base64, out PeerKey? key)
    {
        key = null;
        if (base64 is null || base64.Length is 0 or > 256)
        {
            return false;
        }

        var bytes = new byte[base64.Length];
        if (!Convert.TryFromBase64String(base64, bytes, out var length) || Convert.ToBase64String(bytes, 0, length) != base64)
        {
            return false;
        }

        var spki = bytes.AsSpan(0, length);
        var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportSubjectPublicKeyInfo(spki, out var read);
            if (read != length || !IsP256(ecdsa) || !ecdsa.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spki))
            {
                ecdsa.Dispose();
                return false;
            }
        }
        catch (CryptographicException)
        {
            ecdsa.Dispose();
            return false;
        }

        key = new PeerKey(ecdsa);
        return true;
    }

    public static bool IsValid(string? base64)
    {
        if (!TryImport(base64, out var key))
        {
            return false;
        }

        key!.Dispose();
        return true;
    }

    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        lock (_lock)
        {
            return _key.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
    }

    public void Dispose() => _key.Dispose();

    internal static bool IsP256(ECDsa key) =>
        key.KeySize == 256 && key.ExportParameters(false).Curve.Oid.Value == "1.2.840.10045.3.1.7";
}

/// <summary>The agent's X25519 sealing key, for secrets delivered to it later (design §4.3).</summary>
public static class SealingKeys
{
    // SubjectPublicKeyInfo for X25519 (RFC 8410) is this fixed 12-byte prefix and the 32-byte key.
    private static readonly byte[] SpkiPrefix = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00];

    /// <summary>A strict format check that works whether or not this platform can do X25519.</summary>
    public static bool IsValid(string? base64)
    {
        if (base64 is not { Length: 60 })
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[45];
        return Convert.TryFromBase64String(base64, bytes, out var length)
            && length == 44
            && bytes[..12].SequenceEqual(SpkiPrefix)
            && Convert.ToBase64String(bytes[..44]) == base64;
    }
}

/// <summary>Random values for the channel.</summary>
public static class ChannelRandom
{
    /// <summary>128 random bits, base64url (22 characters).</summary>
    public static string Nonce() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
}

/// <summary>Writes private key files so only the owner can read them.</summary>
public static class KeyFiles
{
    /// <summary>Writes atomically (temp file, then rename), mode 0600 on Unix from the moment the file exists.</summary>
    public static void WriteOwnerOnly(string path, string content)
    {
        var temp = WriteTemp(path, content);
        try
        {
            File.Move(temp, path, overwrite: true);
        }
        finally
        {
            File.Delete(temp);
        }
    }

    /// <summary>
    /// Writes <paramref name="content"/> to a new owner-only temp file next to <paramref name="path"/> and returns its
    /// path, for the caller to move into place.
    /// </summary>
    public static string WriteTemp(string path, string content)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path))!;
        Directory.CreateDirectory(directory);
        var temp = Path.Combine(directory, $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        try
        {
            using (var writer = new StreamWriter(temp, new System.Text.UTF8Encoding(false), options))
            {
                writer.Write(content);
            }

            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            return temp;
        }
        catch
        {
            File.Delete(temp);
            throw;
        }
    }
}
