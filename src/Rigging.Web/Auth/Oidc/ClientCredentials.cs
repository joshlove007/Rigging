using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Rigging.Web.Auth;

/// <summary>
/// How Rigging proves itself at a provider's token endpoint (docs/design-signin.md §7, <c>ClientAuth</c>):
/// <c>secret</c> as HTTP Basic (<c>client_secret_basic</c>, the secret read from <c>ClientSecretFile</c>), or
/// <c>certificate</c> / <c>private_key_jwt</c> as a signed client assertion (RFC 7523) with the key in
/// <c>CertificateFile</c>, which is how Entra takes certificate credentials. A secret or certificate set in Settings is
/// kept encrypted; files are read at each use, so a rotated file needs no restart. Neither is ever logged.
/// </summary>
internal static class ClientCredentials
{
    public const string AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    /// <summary>Adds the client authentication to a token request (form fields and headers).</summary>
    /// <exception cref="InvalidOperationException">The secret or key can't be read.</exception>
    public static void Apply(
        SignInProvider provider, IDataProtectionProvider protection, string tokenEndpoint, HttpRequestMessage request, Dictionary<string, string> form, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(protection);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(form);
        form.Remove("client_secret");
        if (provider.ClientAuth == "none")
        {
            // A public client: PKCE alone (the handler's client_id is in the form already).
            return;
        }

        if (provider.ClientAuth == "secret")
        {
            var secret = provider.SecretProtected is { } stored
                ? Unprotect(protection, SignInProviderStore.SecretPurpose, stored, provider.Id)
                : ReadFile(provider.ClientSecretFile, "ClientSecretFile").Trim();
            var basic = Uri.EscapeDataString(provider.ClientId!) + ":" + Uri.EscapeDataString(secret);
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(basic)));
            return;
        }

        form["client_assertion_type"] = AssertionType;
        form["client_assertion"] = Assertion(provider, protection, tokenEndpoint, now);
    }

    /// <summary>The certificate and its private key: the one made in Settings, else <c>CertificateFile</c>.</summary>
    /// <exception cref="InvalidOperationException">It can't be read.</exception>
    public static X509Certificate2 LoadCertificate(SignInProvider provider, IDataProtectionProvider protection)
    {
        if (provider.CertificateProtected is { } stored)
        {
            try
            {
                return EntraCertificate.Load(protection.CreateProtector(SignInProviderStore.CertificatePurpose).Unprotect(Convert.FromBase64String(stored)));
            }
            catch (CryptographicException e)
            {
                throw new InvalidOperationException($"The certificate of sign-in provider {provider.Id} can't be decrypted; create a new one in Settings.", e);
            }
        }

        var password = provider.CertificatePasswordFile is null ? null : ReadFile(provider.CertificatePasswordFile, "CertificatePasswordFile").Trim();
        try
        {
            return X509CertificateLoader.LoadPkcs12FromFile(ReadablePath(provider.CertificateFile, "CertificateFile"), password);
        }
        catch (CryptographicException e)
        {
            throw new InvalidOperationException($"The CertificateFile of sign-in provider {provider.Id} can't be opened (wrong password, or not a PKCS #12 file).", e);
        }
    }

    private static string Unprotect(IDataProtectionProvider protection, string purpose, string value, string id)
    {
        try
        {
            return protection.CreateProtector(purpose).Unprotect(value);
        }
        catch (CryptographicException e)
        {
            throw new InvalidOperationException($"The client secret of sign-in provider {id} can't be decrypted; enter it again in Settings.", e);
        }
    }

    private static string Assertion(SignInProvider provider, IDataProtectionProvider protection, string tokenEndpoint, DateTimeOffset now)
    {
        using (var certificate = LoadCertificate(provider, protection))
        {
            var descriptor = new SecurityTokenDescriptor
            {
                Issuer = provider.ClientId,
                Audience = tokenEndpoint,
                Subject = new ClaimsIdentity([new Claim("sub", provider.ClientId!), new Claim("jti", Guid.NewGuid().ToString("N"))]),
                IssuedAt = now.UtcDateTime,
                NotBefore = now.UtcDateTime,
                Expires = now.AddMinutes(5).UtcDateTime,
                // X509SigningCredentials adds the certificate's x5t and kid, which Entra matches against its credentials.
                SigningCredentials = new X509SigningCredentials(certificate, SecurityAlgorithms.RsaSha256),
            };
            return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(descriptor);
        }
    }

    // The first line, so a note or a second line in the file never becomes part of the secret.
    private static string ReadFile(string? path, string setting) =>
        File.ReadLines(ReadablePath(path, setting)).FirstOrDefault()?.Trim() is { Length: > 0 } line
            ? line
            : throw new InvalidOperationException($"{setting} is empty.");

    private static string ReadablePath(string? path, string setting) =>
        path is not null && File.Exists(path)
            ? path
            : throw new InvalidOperationException($"The sign-in provider's {setting} ({path ?? "not set"}) can't be read.");
}
