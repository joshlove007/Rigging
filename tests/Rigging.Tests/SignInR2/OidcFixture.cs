using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Rigging.Web.Auth;

namespace Rigging.Tests.SignInR2;

/// <summary>
/// Rigging with three OIDC providers answered by fakes: <c>ship</c> (SHIP preset, client secret, groups mapping),
/// <c>entra</c> (Entra preset, certificate credentials, app role mapping, TOTP fallback) and <c>pinned</c> (a generic
/// provider with a key pin).
/// </summary>
public sealed partial class OidcFixture : IAsyncDisposable
{
    public const string Tenant = "7a3c1e2b-0000-4000-8000-00000000abcd";
    public const string Secret = "a client secret from a file";

    private readonly string _files = Path.Combine(Path.GetTempPath(), "rigging-tests", "oidc-" + Guid.NewGuid().ToString("N"));

    public OidcFixture()
    {
        Directory.CreateDirectory(_files);
        File.WriteAllText(Path.Combine(_files, "ship-secret"), Secret + "\n");
        using var rsa = RSA.Create(2048);
        Certificate = new CertificateRequest("CN=rigging-test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        File.WriteAllBytes(Path.Combine(_files, "entra.pfx"), Certificate.Export(X509ContentType.Pkcs12, "pfx password"));
        File.WriteAllText(Path.Combine(_files, "entra.pfx.password"), "pfx password\n");

        Ship = new FakeOidcProvider("https://ship.test", "rigging") { ExpectedSecret = Secret };
        Entra = new FakeOidcProvider($"https://login.microsoftonline.com/{Tenant}/v2.0", "entra-client") { CheckAssertion = CheckAssertion };
        Pinned = new FakeOidcProvider("https://pinned.test", "rigging-pinned") { ExpectedSecret = Secret };
        PinnedThumbprint = KeyPins.Thumbprint(Pinned.SigningKey)!;
        // Its JWKS also announces the next key from the start, so whenever Rigging reads (and caches) it, it's there.
        Pinned.JwksKeys = [Pinned.SigningKey, PinnedNext];
        PlainToken = new FakeOidcProvider("https://plain-token.test", "rigging") { ExpectedSecret = Secret, TokenEndpoint = "http://plain-token.test/token" };
        Rotating = new FakeOidcProvider("https://rotating.test", "rigging") { ExpectedSecret = Secret };
        PlainAuthorize = new FakeOidcProvider("https://plain-authorize.test", "rigging") { ExpectedSecret = Secret, AuthorizationEndpoint = "http://plain-authorize.test/authorize" };
        Backchannel = new FakeOidcProviders(Ship, Entra, Pinned, PlainToken, Rotating, PlainAuthorize);
        var backchannel = new OidcBackchannel { Handler = Backchannel };

        App = Root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Rigging:PublicUrl", "https://localhost");
            foreach (var (key, value) in Settings())
            {
                builder.UseSetting(key, value);
            }

            builder.ConfigureTestServices(services =>
            {
                services.AddSingleton(backchannel).AddSingleton<IStartupFilter, TestPeer>().AddSingleton<TimeProvider>(Time);
                // Sign-ins never reach the real Microsoft Graph or a picture URL.
                services.AddHttpClient<Rigging.Web.Auth.Profiles.AvatarHttp>().ConfigurePrimaryHttpMessageHandler(() => new NoPictures());
            });
        });
    }

    private sealed class NoPictures : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
    }

    public RiggingFactory Root { get; } = new();

    /// <summary>Rigging's clock; a test may move it on, and must put it back.</summary>
    public ShiftedTime Time { get; } = new();

    private int _freshReads;

    /// <summary>A clock shift past every earlier fresh key read (each at most once a minute), whatever order tests run in.</summary>
    public TimeSpan NextFreshReadShift() => OidcKeyNotes.FreshReadInterval * 2 * Interlocked.Increment(ref _freshReads);

    public WebApplicationFactory<Program> App { get; }

    public FakeOidcProvider Ship { get; }

    public FakeOidcProvider Entra { get; }

    public FakeOidcProvider Pinned { get; }

    public FakeOidcProviders Backchannel { get; }

    /// <summary>A provider whose discovery names a plain http authorization endpoint.</summary>
    public FakeOidcProvider PlainAuthorize { get; }

    /// <summary>A pinned provider whose JWKS a test changes after Rigging has read it.</summary>
    public FakeOidcProvider Rotating { get; }

    /// <summary>A provider whose discovery names a plain http token endpoint.</summary>
    public FakeOidcProvider PlainToken { get; }

    public string PinnedThumbprint { get; }

    /// <summary>The pinned provider's announced, not yet pinned, next key.</summary>
    public Microsoft.IdentityModel.Tokens.RsaSecurityKey PinnedNext { get; } = FakeOidcProvider.NewKey("key-2");

    public X509Certificate2 Certificate { get; }

    public HttpClient Client() => FromItsOwnAddress(App.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = false,
    }));

    /// <summary>A client that keeps no cookies: the test sends them itself.</summary>
    public HttpClient CookielessClient() => FromItsOwnAddress(App.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = false,
        HandleCookies = false,
    }));

    /// <summary>A client whose cookies the test can read, e.g. the session token.</summary>
    public HttpClient Client(CookieContainer cookies) =>
        FromItsOwnAddress(App.CreateDefaultClient(new Uri("https://localhost"), new Microsoft.AspNetCore.Mvc.Testing.Handlers.CookieContainerHandler(cookies)));

    /// <summary>Each client comes from an address of its own, so the per-address limit on sign-in attempts is its own.</summary>
    private static HttpClient FromItsOwnAddress(HttpClient client)
    {
        var bytes = RandomNumberGenerator.GetBytes(3);
        client.DefaultRequestHeaders.Add(TestPeer.Header, $"10.{bytes[0]}.{bytes[1]}.{bytes[2]}");
        return client;
    }

    /// <summary>The whole round trip: start at Rigging, the provider's page, then the callback. Returns the callback's answer.</summary>
    public static async Task<HttpResponseMessage> SignInAsync(HttpClient client, string provider, FakeOidcProvider fake, string subject, string returnUrl = "/settings")
    {
        using var start = await client.GetAsync(new Uri($"/signin/oidc/{provider}?returnUrl={Uri.EscapeDataString(returnUrl)}", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var callback = new Uri(fake.Authorize(start.Headers.Location!, subject));
        return await client.GetAsync(new Uri(callback.PathAndQuery, UriKind.Relative), Ct);
    }

    /// <summary>Where a navigation page (the answer to a callback, or to sign-out) sends the browser.</summary>
    public static async Task<string> NavigationTargetAsync(HttpResponseMessage response)
    {
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{response.StatusCode} to {response.Headers.Location}");
        var match = MetaRefresh().Match(await response.Content.ReadAsStringAsync(Ct));
        Assert.True(match.Success, "not a navigation page");
        return WebUtility.HtmlDecode(match.Groups[1].Value);
    }

    public static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask DisposeAsync()
    {
        await App.DisposeAsync();
        await Root.DisposeAsync();
        Certificate.Dispose();
        try
        {
            Directory.Delete(_files, recursive: true);
        }
        catch (IOException)
        {
            // Cleaned up with the temp folder eventually.
        }
    }

    private bool CheckAssertion(string assertion, string tokenEndpoint)
    {
        var result = new JsonWebTokenHandler().ValidateTokenAsync(assertion, new TokenValidationParameters
        {
            ValidIssuer = "entra-client",
            ValidAudience = tokenEndpoint,
            IssuerSigningKey = new X509SecurityKey(Certificate),
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
        }).GetAwaiter().GetResult();
        return result.IsValid && result.Claims.TryGetValue("sub", out var sub) && (string)sub == "entra-client";
    }

    private IEnumerable<(string, string)> Settings()
    {
        const string p = "Rigging:SignIn:Providers:";
        yield return (p + "ship:Preset", "ship");
        yield return (p + "ship:Enabled", "true");
        yield return (p + "ship:Name", "SHIP");
        yield return (p + "ship:Issuer", "https://ship.test");
        yield return (p + "ship:ClientId", "rigging");
        yield return (p + "ship:ClientSecretFile", Path.Combine(_files, "ship-secret"));
        yield return (p + "ship:GroupMappings:Rigging-Admins", "admin");

        yield return (p + "entra:Preset", "entra");
        yield return (p + "entra:Enabled", "true");
        yield return (p + "entra:Name", "Microsoft");
        yield return (p + "entra:TenantId", Tenant.ToUpperInvariant());
        yield return (p + "entra:ClientId", "entra-client");
        yield return (p + "entra:CertificateFile", Path.Combine(_files, "entra.pfx"));
        yield return (p + "entra:CertificatePasswordFile", Path.Combine(_files, "entra.pfx.password"));
        yield return (p + "entra:GroupMappings:Rigging.Admin", "admin");

        yield return (p + "pinned:Enabled", "true");
        yield return (p + "pinned:Issuer", "https://pinned.test");
        yield return (p + "pinned:ClientId", "rigging-pinned");
        yield return (p + "pinned:ClientSecretFile", Path.Combine(_files, "ship-secret"));
        yield return (p + "pinned:GroupMappings:Admins", "admin");
        yield return (p + "pinned:PinnedKeys:0", PinnedThumbprint);

        yield return (p + "plainauthorize:Enabled", "true");
        yield return (p + "plainauthorize:Issuer", "https://plain-authorize.test");
        yield return (p + "plainauthorize:ClientId", "rigging");
        yield return (p + "plainauthorize:ClientSecretFile", Path.Combine(_files, "ship-secret"));

        yield return (p + "rotating:Enabled", "true");
        yield return (p + "rotating:Issuer", "https://rotating.test");
        yield return (p + "rotating:ClientId", "rigging");
        yield return (p + "rotating:ClientSecretFile", Path.Combine(_files, "ship-secret"));
        yield return (p + "rotating:PinnedKeys:0", KeyPins.Thumbprint(Rotating.SigningKey)!);

        yield return (p + "plaintoken:Enabled", "true");
        yield return (p + "plaintoken:Issuer", "https://plain-token.test");
        yield return (p + "plaintoken:ClientId", "rigging");
        yield return (p + "plaintoken:ClientSecretFile", Path.Combine(_files, "ship-secret"));

        // Nothing answers for it.
        yield return (p + "down:Enabled", "true");
        yield return (p + "down:Issuer", "https://down.test");
        yield return (p + "down:ClientId", "rigging");
        yield return (p + "down:ClientSecretFile", Path.Combine(_files, "ship-secret"));
    }

    public sealed class ShiftedTime : TimeProvider
    {
        public TimeSpan Shift { get; set; }

        public override DateTimeOffset GetUtcNow() => System.GetUtcNow() + Shift;
    }

    [GeneratedRegex("<meta http-equiv=\"refresh\" content=\"0;url=([^\"]*)\"")]
    private static partial Regex MetaRefresh();
}
