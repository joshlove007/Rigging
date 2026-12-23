using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Rigging.Web.Auth;

/// <summary>
/// How Rigging proves itself at a provider's token endpoint (docs/design-signin.md §7, <c>ClientAuth</c>):
/// <c>secret</c> as HTTP Basic (<c>client_secret_basic</c>, the secret read from <c>ClientSecretFile</c>), or
/// <c>certificate</c> / <c>private_key_jwt</c> as a signed client assertion (RFC 7523) with the key in
/// <c>CertificateFile</c>, which is how Entra takes certificate credentials. Secrets are read from their files at each
/// use, so a rotated file needs no restart, and never logged.
/// </summary>
internal static class ClientCredentials
{
    public const string AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    /// <summary>Adds the client authentication to a token request (form fields and headers).</summary>
    /// <exception cref="InvalidOperationException">The secret or key file can't be read.</exception>
    public static void Apply(SignInProvider provider, string tokenEndpoint, HttpRequestMessage request, Dictionary<string, string> form, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(form);
        form.Remove("client_secret");
        if (provider.ClientAuth == "secret")
        {
            var secret = ReadFile(provider.ClientSecretFile, "ClientSecretFile").Trim();
            var basic = Uri.EscapeDataString(provider.ClientId!) + ":" + Uri.EscapeDataString(secret);
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(basic)));
            return;
        }

        form["client_assertion_type"] = AssertionType;
        form["client_assertion"] = Assertion(provider, tokenEndpoint, now);
    }

    private static string Assertion(SignInProvider provider, string tokenEndpoint, DateTimeOffset now)
    {
        var password = provider.CertificatePasswordFile is null ? null : ReadFile(provider.CertificatePasswordFile, "CertificatePasswordFile").Trim();
        X509Certificate2 certificate;
        try
        {
            certificate = X509CertificateLoader.LoadPkcs12FromFile(ReadablePath(provider.CertificateFile, "CertificateFile"), password);
        }
        catch (System.Security.Cryptography.CryptographicException e)
        {
            throw new InvalidOperationException($"Rigging:SignIn:Providers:{provider.Id}:CertificateFile can't be opened (wrong password, or not a PKCS #12 file).", e);
        }

        using (certificate)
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
