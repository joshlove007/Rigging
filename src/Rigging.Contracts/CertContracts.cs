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
public sealed record CertIssueArgs(string CsrDer, IReadOnlyList<string> Names, string Challenge = CertIssueArgs.Dns01, string? ZoneHint = null)
{
    public const string Dns01 = "dns-01";
    public const int MaxNames = 100;
    public const int MaxCsrBytes = 16 * 1024;
}

/// <summary>What <c>cert.issue</c> answers: the chain, leaf first, or a refusal code and a plain sentence.</summary>
public sealed record CertIssueResult(bool Ok, string? ChainPem, DateTimeOffset? NotAfter, string? Code = null, string? Message = null);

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
    /// <summary>The request's DNS names (from its subject alternative names), lower case; null when it can't be read.</summary>
    public static IReadOnlyList<string>? DnsNames(byte[] der)
    {
        ArgumentNullException.ThrowIfNull(der);
        try
        {
            // Extensions are read only to list the names; nothing is signed with them.
            var request = CertificateRequest.LoadSigningRequest(
                der, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
            var names = new List<string>();
            foreach (var extension in request.CertificateExtensions)
            {
                if (extension.Oid?.Value == "2.5.29.17")
                {
                    names.AddRange(new X509SubjectAlternativeNameExtension(extension.RawData, extension.Critical).EnumerateDnsNames());
                }
            }

            return [.. names.Select(Normalize).Distinct(StringComparer.Ordinal)];
        }
        catch (CryptographicException)
        {
            return null;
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
