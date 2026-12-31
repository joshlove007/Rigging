using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Rigging.Agent.Secrets;
using Rigging.Contracts;

namespace Rigging.Agent.Acme;

/// <summary>
/// An ACME account key: ECDSA P-256 signing with ES256 (RFC 7518 §3.4), its JWK (RFC 7517) and JWK thumbprint
/// (RFC 7638). Never printed.
/// </summary>
internal sealed class AcmeKey : IDisposable
{
    private readonly ECDsa _key;

    private AcmeKey(ECDsa key) => _key = key;

    public static AcmeKey Create() => new(ECDsa.Create(ECCurve.NamedCurves.nistP256));

    /// <summary>A key from its PKCS#8 form in base64, as <see cref="Export"/> wrote it.</summary>
    public static AcmeKey Import(string pkcs8)
    {
        var key = ECDsa.Create();
        try
        {
            key.ImportPkcs8PrivateKey(Convert.FromBase64String(pkcs8), out _);
            if (key.KeySize != 256)
            {
                throw new CryptographicException("Not a P-256 key.");
            }

            return new AcmeKey(key);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    public string Export() => Convert.ToBase64String(_key.ExportPkcs8PrivateKey());

    /// <summary>The public key as a JWK, with its members in the order RFC 7638 hashes them.</summary>
    public JsonObject Jwk()
    {
        var p = _key.ExportParameters(includePrivateParameters: false);
        return new JsonObject { ["crv"] = "P-256", ["kty"] = "EC", ["x"] = Base64Url(p.Q.X!), ["y"] = Base64Url(p.Q.Y!) };
    }

    /// <summary>The JWK thumbprint (RFC 7638): base64url of SHA-256 over the required members, sorted, no spaces.</summary>
    public string Thumbprint()
    {
        var jwk = Jwk();
        var canonical = $"{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{(string)jwk["x"]!}\",\"y\":\"{(string)jwk["y"]!}\"}}";
        return Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    /// <summary>
    /// A flattened JWS (RFC 7515 §7.2.2) for ACME (RFC 8555 §6.2): ES256, the nonce and URL in the protected header,
    /// and either the account URL (<paramref name="kid"/>) or, before there's one, the JWK. A null
    /// <paramref name="payload"/> is a POST-as-GET, with an empty payload.
    /// </summary>
    public JsonObject Sign(Uri url, string nonce, string? kid, JsonNode? payload)
    {
        var header = new JsonObject { ["alg"] = "ES256", ["nonce"] = nonce, ["url"] = url.AbsoluteUri };
        if (kid is null)
        {
            header["jwk"] = Jwk();
        }
        else
        {
            header["kid"] = kid;
        }

        var protectedPart = Base64Url(Encoding.UTF8.GetBytes(header.ToJsonString()));
        var payloadPart = payload is null ? "" : Base64Url(Encoding.UTF8.GetBytes(payload.ToJsonString()));
        // .NET signs ECDSA in the IEEE P1363 form (r and s, 32 bytes each), which is what JWS wants.
        var signature = _key.SignData(Encoding.ASCII.GetBytes($"{protectedPart}.{payloadPart}"), HashAlgorithmName.SHA256);
        return new JsonObject { ["protected"] = protectedPart, ["payload"] = payloadPart, ["signature"] = Base64Url(signature) };
    }

    public static string Base64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public override string ToString() => "AcmeKey";

    public void Dispose() => _key.Dispose();
}

/// <summary>Where account keys are kept: one per ACME directory.</summary>
internal interface IAcmeAccountKeys
{
    /// <summary>The account key for <paramref name="directory"/>, made and stored on first use.</summary>
    AcmeKey For(Uri directory);
}

/// <summary>
/// Account keys in the agent's secret store, one per directory (<c>acme/account/&lt;sha256 of the URL&gt;</c>), so
/// Let's Encrypt's staging and production accounts are separate.
/// </summary>
internal sealed class StoredAcmeAccountKeys(SecretStore store) : IAcmeAccountKeys
{
    public const string Prefix = "acme/account/";
    public const string Kind = "acme-account-key";

    private readonly Lock _lock = new();

    public static string Name(Uri directory) =>
        Prefix + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(directory.AbsoluteUri)))[..32];

    public AcmeKey For(Uri directory)
    {
        lock (_lock)
        {
            var name = Name(directory);
            if (store.Get(name) is { } stored)
            {
                return AcmeKey.Import(stored.Value);
            }

            var key = AcmeKey.Create();
            store.Put(name, new SecretPut(Kind, key.Export(), [new SecretUse("acme", directory.Host, "ACME account")], Origin: null));
            return key;
        }
    }
}
