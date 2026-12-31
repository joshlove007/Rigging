using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Rigging.Contracts;

/// <summary>
/// <c>cert.issue</c>: has the agent get a certificate for someone else's signing request through ACME DNS-01. The CSR
/// is public; the private key stays with whoever made it (HomePort, contract C26). The control plane never sends DNS
/// credentials: the agent answers the challenge with its own.
/// </summary>
/// <param name="CsrDer">The PKCS #10 request, DER, base64.</param>
/// <param name="Names">Exactly the DNS names the request lists.</param>
/// <param name="Challenge">Only <see cref="Dns01"/>.</param>
/// <param name="ZoneHint">The zone the control plane expects the names in, or null to let the agent pick.</param>
/// <param name="Staging">Order from Let's Encrypt's staging service, whose certificates nothing trusts, to test.</param>
public sealed record CertIssueArgs(
    string CsrDer, IReadOnlyList<string> Names, string Challenge = CertIssueArgs.Dns01, string? ZoneHint = null, bool Staging = false)
{
    public const string Dns01 = "dns-01";
    public const int MaxNames = 100;
    public const int MaxCsrBytes = 16 * 1024;
}

/// <summary>What <c>cert.issue</c> answers: the chain, leaf first, or a refusal code and a plain sentence.</summary>
/// <param name="Staging">The agent used the staging service. An agent too old to know about it answers false.</param>
public sealed record CertIssueResult(
    bool Ok, string? ChainPem, DateTimeOffset? NotAfter, string? Code = null, string? Message = null, bool Staging = false);

/// <summary>The agent's own refusal codes for <c>cert.issue</c>. The ACME client may answer others (<c>acme.*</c>).</summary>
public static class CertIssueCodes
{
    public const string ChallengeNotSupported = "acme.challenge-not-supported";
    public const string BadCsr = "acme.bad-csr";
    public const string NamesMismatch = "acme.names-mismatch";
    public const string DnsNotSetUp = "acme.dns-not-set-up";
    public const string Failed = "acme.failed";
}

/// <summary>Reading the names out of a signing request, the same way on both sides of the channel.</summary>
public static class SigningRequests
{
    /// <summary>
    /// The request's DNS names (from its subject alternative names), lower case; null when it can't be read or Let's
    /// Encrypt wouldn't take it (<see cref="Problem"/>).
    /// </summary>
    public static IReadOnlyList<string>? DnsNames(byte[] der) => Read(der).Names;

    /// <summary>
    /// Why Let's Encrypt wouldn't take the request, checked before an order is counted: a signature that doesn't fit, a
    /// key other than RSA of 2048 to 4096 bits or EC P-256 or P-384, a subject alternative name that isn't a DNS name,
    /// more than one such extension, or none. Null when it's fine.
    /// </summary>
    public static string? Problem(byte[] der) => Read(der).Problem;

    private static readonly string[] Curves = ["1.2.840.10045.3.1.7", "1.3.132.0.34"];
    private static readonly string[] CurveNames = ["nistP256", "ECDSA_P256", "nistP384", "ECDSA_P384"];

    private static (IReadOnlyList<string>? Names, string? Problem) Read(byte[] der)
    {
        ArgumentNullException.ThrowIfNull(der);
        try
        {
            // Extensions are read only to list the names; nothing is signed with them.
            var request = CertificateRequest.LoadSigningRequest(
                der, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
            if (KeyProblem(request.PublicKey) is { } weak)
            {
                return (null, weak);
            }

            var sans = request.CertificateExtensions.Where(e => e.Oid?.Value == "2.5.29.17").ToList();
            if (sans.Count != 1)
            {
                return (null, sans.Count == 0 ? "The signing request lists no names." : "The signing request has more than one list of names.");
            }

            var names = new List<string>();
            var reader = new AsnReader(sans[0].RawData, AsnEncodingRules.DER).ReadSequence();
            while (reader.HasData)
            {
                var tag = reader.PeekTag();
                if (tag != DnsNameTag)
                {
                    return (null, "The signing request lists a name that isn't a DNS name (an address, email or URI).");
                }

                names.Add(reader.ReadCharacterString(UniversalTagNumber.IA5String, DnsNameTag));
            }

            return names.Count == 0
                ? (null, "The signing request lists no names.")
                : ([.. names.Select(Normalize).Distinct(StringComparer.Ordinal)], null);
        }
        catch (Exception e) when (e is CryptographicException or AsnContentException)
        {
            return (null, "The signing request can't be read, or its signature doesn't fit its key.");
        }
    }

    private static readonly Asn1Tag DnsNameTag = new(TagClass.ContextSpecific, 2);

    private static string? KeyProblem(PublicKey key)
    {
        switch (key.Oid.Value)
        {
            case "1.2.840.113549.1.1.1":
                using (var rsa = key.GetRSAPublicKey())
                {
                    return rsa switch
                    {
                        { KeySize: < 2048 } or null => "The signing request's RSA key is shorter than 2048 bits.",
                        { KeySize: > 4096 } => "The signing request's RSA key is longer than 4096 bits, which Let's Encrypt refuses.",
                        _ => null,
                    };
                }

            case "1.2.840.10045.2.1":
                using (var ec = key.GetECDsaPublicKey())
                {
                    var curve = ec?.ExportParameters(false).Curve.Oid;
                    return curve is not null && (Curves.Contains(curve.Value) || CurveNames.Contains(curve.FriendlyName))
                        ? null
                        : "The signing request's key isn't on a curve Let's Encrypt takes (P-256 or P-384).";
                }

            default:
                return "The signing request's key is neither RSA nor EC.";
        }
    }

    /// <summary>The DER of a PEM <c>CERTIFICATE REQUEST</c>; null when it isn't one.</summary>
    public static byte[]? FromPem(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem) || pem.Length > 64 * 1024)
        {
            return null;
        }

        try
        {
            var fields = PemEncoding.Find(pem);
            if (pem[fields.Label] is not ("CERTIFICATE REQUEST" or "NEW CERTIFICATE REQUEST"))
            {
                return null;
            }

            return Convert.FromBase64String(pem[fields.Base64Data]);
        }
        catch (Exception e) when (e is ArgumentException or FormatException)
        {
            return null;
        }
    }

    /// <summary>Lower case, without a final dot.</summary>
    public static string Normalize(string name) => (name ?? "").Trim().TrimEnd('.').ToLowerInvariant();

    /// <summary>The same names, ignoring order, case and a final dot.</summary>
    public static bool SameNames(IEnumerable<string> a, IEnumerable<string> b) =>
        a.Select(Normalize).ToHashSet(StringComparer.Ordinal).SetEquals(b.Select(Normalize));
}
