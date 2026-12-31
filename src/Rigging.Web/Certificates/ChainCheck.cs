using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Rigging.Contracts;

namespace Rigging.Web.Certificates;

/// <summary>
/// The checks Rigging runs on a chain before it sends it (C26, "Check before publishing"): it reads as PEM, the leaf
/// has the request's key and exactly its names (no address or email beside them), it's valid now, and each certificate signed the one before it. Whether
/// HomePort trusts the authority is HomePort's to say (<c>certificates.not-trusted</c>).
/// </summary>
internal static class ChainCheck
{
    public sealed record Leaf(string Fingerprint, DateTimeOffset NotBefore, DateTimeOffset NotAfter);

    /// <summary>The leaf, or a plain sentence saying what's wrong.</summary>
    public static (Leaf? Leaf, string? Problem) Check(string chainPem, byte[] csrDer, IReadOnlyList<string> names, DateTimeOffset now)
    {
        var certificates = new X509Certificate2Collection();
        try
        {
            if (chainPem.Length > 64 * 1024)
            {
                return (null, "The chain is over 64 KiB.");
            }

            certificates.ImportFromPem(chainPem);
            if (certificates.Count == 0)
            {
                return (null, "The chain has no certificate in it.");
            }

            var leaf = certificates[0];
            var request = CertificateRequest.LoadSigningRequest(csrDer, HashAlgorithmName.SHA256);
            if (!leaf.PublicKey.EncodedKeyValue.RawData.AsSpan().SequenceEqual(request.PublicKey.EncodedKeyValue.RawData)
                || !leaf.PublicKey.Oid.Value!.Equals(request.PublicKey.Oid.Value, StringComparison.Ordinal))
            {
                return (null, "The certificate wasn't made from HomePort's signing request.");
            }

            var san = leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().SelectMany(e => e.EnumerateDnsNames());
            if (!OnlyDnsNames(leaf) || !SigningRequests.SameNames(san, names))
            {
                return (null, "The certificate's names aren't exactly the ones asked for.");
            }

            var notBefore = new DateTimeOffset(leaf.NotBefore.ToUniversalTime(), TimeSpan.Zero);
            var notAfter = new DateTimeOffset(leaf.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            if (now < notBefore || now > notAfter)
            {
                return (null, "The certificate isn't valid now.");
            }

            if (certificates.Count > 1 && !SignedInOrder(certificates, now))
            {
                return (null, "The chain is out of order, or a certificate in it didn't sign the one before it.");
            }

            return (new Leaf(Convert.ToHexStringLower(SHA256.HashData(leaf.RawData)), notBefore, notAfter), null);
        }
        catch (Exception e) when (e is CryptographicException or AsnContentException)
        {
            return (null, "The chain can't be read.");
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    /// <summary>The leaf's fingerprint, or null when the chain can't be read.</summary>
    public static string? Fingerprint(string chainPem)
    {
        try
        {
            var pem = PemEncoding.Find(chainPem);
            return Convert.ToHexStringLower(SHA256.HashData(Convert.FromBase64String(chainPem[pem.Base64Data])));
        }
        catch (Exception e) when (e is ArgumentException or FormatException)
        {
            return null;
        }
    }

    // Everything the certificate is for must be a DNS name: an IP or email address is a mismatch to HomePort too.
    private static bool OnlyDnsNames(X509Certificate2 leaf)
    {
        foreach (var extension in leaf.Extensions.Where(e => e.Oid?.Value == "2.5.29.17"))
        {
            var entries = new AsnReader(extension.RawData, AsnEncodingRules.BER).ReadSequence();
            while (entries.HasData)
            {
                if (!entries.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 2)))
                {
                    return false;
                }

                entries.ReadEncodedValue();
            }
        }

        return true;
    }

    // Each one issued by the next: the chain is built with the last one as its only root, so every signature is checked.
    private static bool SignedInOrder(X509Certificate2Collection certificates, DateTimeOffset now)
    {
        for (var i = 0; i + 1 < certificates.Count; i++)
        {
            if (certificates[i].IssuerName.RawData.AsSpan().SequenceEqual(certificates[i + 1].SubjectName.RawData) is false
                || certificates[i].Thumbprint == certificates[i + 1].Thumbprint)
            {
                return false;
            }
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(certificates[^1]);
        for (var i = 1; i < certificates.Count - 1; i++)
        {
            chain.ChainPolicy.ExtraStore.Add(certificates[i]);
        }

        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        chain.ChainPolicy.VerificationTimeIgnored = false;
        // The top one is taken as given here (it may be an intermediate); HomePort checks the trust.
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
        if (!chain.Build(certificates[0]))
        {
            return chain.ChainStatus.All(s => s.Status is X509ChainStatusFlags.NoError or X509ChainStatusFlags.UntrustedRoot
                or X509ChainStatusFlags.PartialChain) && chain.ChainElements.Count == certificates.Count;
        }

        return chain.ChainElements.Count == certificates.Count;
    }
}
