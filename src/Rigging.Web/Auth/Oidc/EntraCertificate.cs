using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Rigging.Web.Auth;

/// <summary>
/// The certificate Rigging can sign in to Microsoft Entra ID with instead of a client secret (copied from HomePort).
/// Rigging makes it itself and keeps it encrypted with Data Protection; only the public part ever leaves Rigging, for an
/// admin to upload to the app registration.
/// </summary>
internal static class EntraCertificate
{
    private static readonly TimeSpan ValidFor = TimeSpan.FromDays(730);

    /// <summary>A new self-signed certificate with its private key, as PKCS #12 without a password.</summary>
    public static byte[] CreatePfx(DateTimeOffset now)
    {
        using var rsa = RSA.Create(3072);
        var request = new CertificateRequest("CN=Rigging Entra ID sign-in", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var created = request.CreateSelfSigned(now.AddDays(-1), now + ValidFor);
        return created.Export(X509ContentType.Pkcs12);
    }

    public static X509Certificate2 Load(byte[] pfx) => X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.EphemeralKeySet);

    /// <summary>The public certificate (DER, a <c>.cer</c> file) to upload to the app registration.</summary>
    public static byte[] PublicCertificate(X509Certificate2 certificate) => certificate.Export(X509ContentType.Cert);
}
