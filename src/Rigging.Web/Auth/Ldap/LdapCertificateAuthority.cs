using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Rigging.Web.Auth.Ldap;

/// <summary>
/// The CA certificate(s) an admin uploaded for the LDAP / Active Directory connection (copied from HomePort), stored as
/// <c>&lt;DataPath&gt;/certs/ldap-ca.pem</c>. While one is uploaded, the directory's certificate must chain to it (and
/// only to it) and match the server's host name.
/// <para>
/// How it's applied depends on the platform (see <see cref="LdapGateway"/>): on Windows a managed check
/// (<see cref="IsTrusted"/>) answers the LDAP library's certificate callback. On Linux that callback isn't available,
/// so OpenLDAP itself checks against <see cref="TrustDirectory"/>: a folder holding only these certificates, one per file,
/// named by their OpenSSL subject hash, which both of libldap's TLS backends read (GnuTLS loads every file in it,
/// OpenSSL looks the issuer up by that hash).
/// </para>
/// <para>
/// With <paramref name="removeEarlierFolders"/> off (the admin command, which runs beside a web app that may be binding
/// with an earlier folder right now) this instance never removes other folders; the web app removes them at its next start.
/// </para>
/// </summary>
internal sealed class LdapCertificateAuthority(string certsDirectory, bool removeEarlierFolders = true)
{
    public const string FileName = "ldap-ca.pem";

    private static readonly UTF32Encoding Utf32BigEndian = new(bigEndian: true, byteOrderMark: false, throwOnInvalidCharacters: true);

    private readonly Lock _lock = new();
    private (DateTime Written, long Length, X509Certificate2Collection Certificates, string? Directory)? _cached;
    private bool _cleanedUp;

    /// <summary>Where the uploaded CA lives.</summary>
    public string FilePath => Path.Combine(certsDirectory, FileName);

    /// <summary>
    /// The CA of the install whose data folder is <paramref name="dataPath"/>, as the web app and the admin command use it.
    /// The admin command passes <paramref name="removeEarlierFolders"/> false, see the class summary.
    /// </summary>
    public static LdapCertificateAuthority ForDataPath(string dataPath, bool removeEarlierFolders = true) =>
        new(Path.Combine(dataPath, "certs"), removeEarlierFolders);

    /// <summary>Generated per CA content; never edit it, it's rebuilt from <see cref="FilePath"/>.</summary>
    private string TrustRoot => Path.Combine(certsDirectory, "ldap-ca.d");

    public bool IsUploaded => GetTrust().State != LdapTrustState.None;

    /// <summary>
    /// <see cref="GetTrust"/> as an LDAP connection on this platform needs it, with the folder on Linux, where OpenLDAP
    /// reads the CA from it. What the gateway uses, so a status shown from it is what binds will meet.
    /// </summary>
    public LdapTrust GetConnectionTrust() => GetTrust(withDirectory: !OperatingSystem.IsWindows());

    /// <summary>
    /// The uploaded CA as the LDAP connection needs it: <see cref="LdapTrustState.None"/> when nothing is uploaded,
    /// <see cref="LdapTrustState.Ready"/> with the certificates (and, with <paramref name="withDirectory"/>, the folder
    /// for OpenLDAP's <c>LDAP_OPT_X_TLS_CACERTDIR</c>), or <see cref="LdapTrustState.Error"/> when a CA is there but
    /// can't be read or prepared. TLS must then be refused, never fall back to the platform's trust. Never throws.
    /// Each CA content gets its own folder, written completely before it is used, so a connection never sees a
    /// half-written one.
    /// </summary>
    public LdapTrust GetTrust(bool withDirectory = false)
    {
        lock (_lock)
        {
            try
            {
                DateTime written;
                long length;
                try
                {
                    // Unlike File.Exists, this tells "not there" apart from "can't look" (permissions, I/O).
                    _ = File.GetAttributes(FilePath);
                    var file = new FileInfo(FilePath);
                    (written, length) = (file.LastWriteTimeUtc, file.Length);
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    _cached = null;
                    return LdapTrust.None;
                }

                if (_cached is not { } cached || cached.Written != written || cached.Length != length)
                {
                    if (CustomCertificateAuthority.Parse(File.ReadAllBytes(FilePath)) is not { } certificates)
                    {
                        _cached = null;
                        return LdapTrust.Failed("the file holds no usable certificate; upload it again");
                    }

                    cached = (written, length, certificates, null);
                    _cached = cached;
                }

                if (withDirectory && cached.Directory is null)
                {
                    cached = cached with { Directory = WriteTrustDirectory(cached.Certificates) };
                    _cached = cached;
                }

                return new LdapTrust(LdapTrustState.Ready, cached.Certificates, cached.Directory, null);
            }
            catch (Exception ex)
            {
                // I/O and permission errors, a sharing violation, a name that can't be hashed: refuse, retry next time.
                return LdapTrust.Failed(ex.Message);
            }
        }
    }

    /// <summary>
    /// Stores an upload (PEM or DER, at most <see cref="CustomCertificateAuthority.MaxFileBytes"/>, certificates only, no
    /// private key) as PEM: written to a temporary file and moved over the old one, so it's never read half-written and
    /// a failed write keeps the previous CA. Returns whether it was stored and what's wrong, if anything: an unusable
    /// upload isn't stored; a stored one whose trust folder can't be written yet makes LDAP over TLS refuse until it can.
    /// </summary>
    public async Task<(bool Saved, string? Error)> SaveAsync(byte[] upload, CancellationToken cancellationToken)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        if (CustomCertificateAuthority.Parse(upload) is not { } certificates)
        {
            return (false, "Upload a CA certificate (PEM or DER, at most 64 KB) without a private key.");
        }

        // The trust folder names each certificate by its subject hash; a name that can't be hashed would break every
        // connection later, so refuse it now.
        try
        {
            foreach (var certificate in certificates)
            {
                _ = SubjectHash(certificate.SubjectName);
            }
        }
        catch (Exception ex) when (ex is AsnContentException or CryptographicException or ArgumentException)
        {
            return (false, "This certificate's name can't be read; upload the CA certificate as your directory's CA issued it.");
        }

        // What's stored is PEM, about a third bigger than a DER upload, and must still be readable within the limit.
        var pem = CustomCertificateAuthority.ToPem(certificates);
        if (Encoding.ASCII.GetByteCount(pem) > CustomCertificateAuthority.MaxFileBytes)
        {
            return (false, "Upload a CA certificate (PEM or DER, at most 64 KB) without a private key.");
        }

        Directory.CreateDirectory(certsDirectory);
        var temporary = $"{FilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            await File.WriteAllTextAsync(temporary, pem, cancellationToken);
            File.Move(temporary, FilePath, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }

        Forget();
        var trust = GetTrust(withDirectory: true);
        return (true, trust.State == LdapTrustState.Ready ? null : $"Saved, but it can't be used yet: {trust.Error}");
    }

    public void Remove()
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        File.Delete(FilePath);
        Forget();
    }

    /// <summary>
    /// The managed check (Windows): <paramref name="certificate"/> chains to one of <paramref name="roots"/> only, is valid
    /// now, allows TLS server authentication, and its subject alternative names (or common name) match
    /// <paramref name="host"/>.
    /// </summary>
    public static bool IsTrusted(X509Certificate2 certificate, X509Certificate2Collection roots, string host)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(roots);
        if (roots.Count == 0 || string.IsNullOrWhiteSpace(host) || !CustomCertificateAuthority.ValidateChain(certificate, roots))
        {
            return false;
        }

        try
        {
            return certificate.MatchesHostname(host.Trim().TrimEnd('.'), allowWildcards: true, allowCommonName: true);
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    /// <summary>
    /// OpenSSL's subject name hash (<c>openssl x509 -subject_hash</c>), the file name OpenSSL-based libldap looks a CA up
    /// by: the first four bytes of the SHA-1 of the name's canonical encoding, as a little-endian number in hex.
    /// </summary>
    public static string SubjectHash(X500DistinguishedName name)
    {
        ArgumentNullException.ThrowIfNull(name);
        // A file name OpenSSL computes this way, not a security check.
#pragma warning disable CA5350
        var digest = SHA1.HashData(CanonicalName(name.RawData));
#pragma warning restore CA5350
        var value = digest[0] | ((uint)digest[1] << 8) | ((uint)digest[2] << 16) | ((uint)digest[3] << 24);
        return value.ToString("x8", CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// OpenSSL's canonical name encoding: each RDN's SET re-encoded (without the outer SEQUENCE), with string values
    /// converted to UTF8String, trimmed, inner whitespace runs collapsed to one space and ASCII letters lowercased.
    /// </summary>
    internal static byte[] CanonicalName(ReadOnlyMemory<byte> der)
    {
        var output = new AsnWriter(AsnEncodingRules.DER);
        var name = new AsnReader(der, AsnEncodingRules.BER).ReadSequence();
        while (name.HasData)
        {
            var rdn = name.ReadSetOf();
            using (output.PushSetOf())
            {
                while (rdn.HasData)
                {
                    var attribute = rdn.ReadSequence();
                    using (output.PushSequence())
                    {
                        output.WriteObjectIdentifier(attribute.ReadObjectIdentifier());
                        var tag = attribute.PeekTag();
                        var value = attribute.ReadEncodedValue();
                        if (CanonicalText(tag, value) is { } text)
                        {
                            output.WriteCharacterString(UniversalTagNumber.UTF8String, text);
                        }
                        else
                        {
                            output.WriteEncodedValue(value.Span);
                        }
                    }
                }
            }
        }

        return output.Encode();
    }

    private static string? CanonicalText(Asn1Tag tag, ReadOnlyMemory<byte> encoded)
    {
        if (tag.TagClass != TagClass.Universal || tag.IsConstructed)
        {
            return null;
        }

        var reader = new AsnReader(encoded, AsnEncodingRules.BER);
        string text;
        switch ((UniversalTagNumber)tag.TagValue)
        {
            case UniversalTagNumber.UTF8String:
            case UniversalTagNumber.BMPString:
            text = reader.ReadCharacterString((UniversalTagNumber)tag.TagValue);
            break;
            case UniversalTagNumber.UniversalString:
            // UCS-4, big-endian, which AsnReader doesn't decode. Like OpenSSL, refuse code points that aren't valid.
            text = Utf32BigEndian.GetString(PrimitiveContents(encoded.Span));
                break;
            case UniversalTagNumber.PrintableString:
            case UniversalTagNumber.IA5String:
            case UniversalTagNumber.VisibleString:
            case UniversalTagNumber.T61String:
                // OpenSSL takes these one byte per character (Latin-1) without checking the type's character set, and
                // real certificates do break it ("AT&T" in a PrintableString), so do the same rather than refuse them.
                // AsnReader refuses such content for these tags, so take the primitive value's octets directly.
            text = Encoding.Latin1.GetString(PrimitiveContents(encoded.Span));
                break;
            default:
                return null;
        }

        var builder = new StringBuilder(text.Length);
        var span = text.AsSpan().Trim(" \t\n\v\f\r");
        for (var i = 0; i < span.Length; i++)
        {
            var c = span[i];
            if (c is ' ' or '\t' or '\n' or '\v' or '\f' or '\r')
            {
                builder.Append(' ');
                while (i + 1 < span.Length && span[i + 1] is ' ' or '\t' or '\n' or '\v' or '\f' or '\r')
                {
                    i++;
                }
            }
            else
            {
                builder.Append(char.IsAsciiLetterUpper(c) ? (char)(c | 0x20) : c);
            }
        }

        return builder.ToString();
    }

    // The contents octets of a primitive value (after its tag and length).
    private static ReadOnlySpan<byte> PrimitiveContents(ReadOnlySpan<byte> encoded)
    {
        AsnDecoder.ReadEncodedValue(encoded, AsnEncodingRules.BER, out var start, out var length, out _);
        return encoded.Slice(start, length);
    }

    private void Forget()
    {
        lock (_lock)
        {
            _cached = null;
        }
    }

    private string WriteTrustDirectory(X509Certificate2Collection certificates)
    {
        var content = certificates.SelectMany(certificate => certificate.RawData).ToArray();
        var target = Path.Combine(TrustRoot, Convert.ToHexStringLower(SHA256.HashData(content))[..16]);
        if (!Directory.Exists(target))
        {
            var temporary = Path.Combine(TrustRoot, $".{Guid.NewGuid():N}.tmp");
            Directory.CreateDirectory(temporary);
            var used = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var certificate in certificates)
            {
                var hash = SubjectHash(certificate.SubjectName);
                var index = used[hash] = used.GetValueOrDefault(hash, -1) + 1;
                File.WriteAllText(Path.Combine(temporary, $"{hash}.{index.ToString(CultureInfo.InvariantCulture)}"), certificate.ExportCertificatePem() + "\n");
            }

            try
            {
                Directory.Move(temporary, target);
            }
            catch (IOException) when (Directory.Exists(target))
            {
                // Another process built the same one first.
                Directory.Delete(temporary, recursive: true);
            }
        }

        // Folders of earlier uploads go, but only the first time this process prepares one: until then no connection of
        // this process can be using them, while later a bind may still be reading the previous folder when a new CA is
        // uploaded. The few left behind meanwhile are removed at the next start.
        if (_cleanedUp || !removeEarlierFolders)
        {
            return target;
        }

        _cleanedUp = true;
        foreach (var old in Directory.EnumerateDirectories(TrustRoot).Where(path => !string.Equals(path, target, StringComparison.Ordinal)))
        {
            try
            {
                Directory.Delete(old, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Best effort; tried again after the next upload.
            }
        }

        return target;
    }
}

internal enum LdapTrustState
{
    None,
    Ready,
    Error,
}

/// <summary>See <see cref="LdapCertificateAuthority.GetTrust"/>.</summary>
internal sealed record LdapTrust(LdapTrustState State, X509Certificate2Collection Certificates, string? Directory, string? Error)
{
    public static LdapTrust None { get; } = new(LdapTrustState.None, [], null, null);

    public static LdapTrust Failed(string error) => new(LdapTrustState.Error, [], null, error);
}

/// <summary>Reading uploaded CA certificates (from HomePort's integrations).</summary>
internal static class CustomCertificateAuthority
{
    public const string ServerAuthenticationOid = "1.3.6.1.5.5.7.3.1";

    /// <summary>Largest certificate file accepted, PEM or DER.</summary>
    public const int MaxFileBytes = 64 * 1024;

    /// <summary>True when <paramref name="leaf"/> chains up to one of <paramref name="roots"/> (and only those), host name not checked.</summary>
    public static bool ValidateChain(X509Certificate2 leaf, X509Certificate2Collection roots)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(roots);
        // Home-made CAs rarely publish revocation lists.
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthenticationOid));
        return chain.Build(leaf);
    }

    /// <summary>
    /// The certificates in an uploaded file (PEM with one or more certificates, or a single DER certificate), or null
    /// when it holds none or also holds a private key (never wanted here, so never stored).
    /// </summary>
    public static X509Certificate2Collection? Parse(byte[] bytes)
    {
        if (bytes.Length is 0 or > MaxFileBytes)
        {
            return null;
        }

        var text = Encoding.ASCII.GetString(bytes);
        if (text.Contains("PRIVATE KEY", StringComparison.Ordinal))
        {
            return null;
        }

        var certificates = new X509Certificate2Collection();
        try
        {
            if (text.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
            {
                certificates.ImportFromPem(text);
            }
            else
            {
                certificates.Add(X509CertificateLoader.LoadCertificate(bytes));
            }
        }
        catch (CryptographicException)
        {
            return null;
        }

        return certificates.Count > 0 ? certificates : null;
    }

    /// <summary>The certificates as PEM text, the form the CA file is stored in.</summary>
    public static string ToPem(X509Certificate2Collection certificates) =>
        string.Join('\n', certificates.Select(certificate => certificate.ExportCertificatePem())) + "\n";
}
