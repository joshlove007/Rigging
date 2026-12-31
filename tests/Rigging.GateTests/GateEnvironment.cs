using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Playwright;
using Rigging.Tests.SignInR2;
using Rigging.Web.Auth;

namespace Rigging.GateTests;

/// <summary>
/// Rigging behind HomePort's gate, signing in through a fake Entra in a real browser (docs/design-signin.md §9):
/// <list type="bullet">
/// <item>Rigging and the fake provider's browser endpoints run here, on Kestrel over HTTPS;</item>
/// <item>HomePort runs in a <c>rigging-test-homeport-*</c> container that answers for <c>home.example.test</c> (its own
/// pages) and <c>rigging.example.test</c> (the gated app, proxied back to Rigging here);</item>
/// <item>Chromium runs in a <c>rigging-test-browser-*</c> container on the same Docker network, driven over Playwright's
/// protocol, and reaches the fake provider as <c>idp.test</c>.</item>
/// </list>
/// Everything is started on first use and removed afterwards.
/// </summary>
public sealed partial class GateEnvironment : IAsyncDisposable
{
    public const string HomeHost = "home.example.test";
    public const string RiggingHost = "rigging.example.test";
    public const string IdpHost = "idp.test";
    public const string Tenant = "5b0c3a1e-0000-4000-8000-0000000000aa";
    public const string ClientId = "rigging-gate-test";
    public const string PersonObjectId = "0f4e2a77-0000-4000-8000-00000000c0de";
    public const string HomePortAdmin = "hpadmin";
    public const string PlaywrightImage = "mcr.microsoft.com/playwright:v1.66.1-noble";
    private const string PlaywrightVersion = "1.66.1";
    private const string PfxPassword = "gate-test";

    private readonly string _id = Guid.NewGuid().ToString("N")[..8];
    private readonly string _files;
    private readonly SemaphoreSlim _starting = new(1, 1);
    private readonly List<string> _containers = [];
    private bool _started;
    private bool _network;
    private Exception? _failed;
    private X509Certificate2? _certificate;
    private WebApplication? _idp;
    private RiggingOnKestrel? _rigging;
    private IPlaywright? _playwright;
    private int _riggingPort;
    private int _idpPort;
    private int _appId;

    public GateEnvironment() => _files = Path.Combine(Path.GetTempPath(), "rigging-gate-tests", _id);

    /// <summary>Set by CI (and by anyone with Docker who wants to run them): <c>RIGGING_GATE_TESTS=1</c>.</summary>
    public static bool Enabled => Environment.GetEnvironmentVariable("RIGGING_GATE_TESTS") == "1";

    public static string HomePortImage => Environment.GetEnvironmentVariable("RIGGING_GATE_HOMEPORT_IMAGE") is { Length: > 0 } image
        ? image
        : "docker.io/joshlove007/homeport:latest";

    public string HomePortPassword { get; } = "gate-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12));

    public FakeOidcProvider Entra { get; private set; } = null!;

    public IBrowser Browser { get; private set; } = null!;

    /// <summary>The query strings of the provider's end-session requests, in order.</summary>
    public ConcurrentQueue<string> Logouts { get; } = new();

    public IServiceProvider RiggingServices => _rigging!.Services;

    private string Network => "rigging-test-net-" + _id;

    private string HomePort => "rigging-test-homeport-" + _id;

    private string BrowserContainer => "rigging-test-browser-" + _id;

    // Docker Desktop reaches the host's loopback as host.docker.internal; on Linux that's the bridge's gateway.
    private static IPAddress Bind => RuntimeInformation.IsOSPlatform(OSPlatform.Linux) ? IPAddress.Any : IPAddress.Loopback;

    public async Task StartAsync()
    {
        await _starting.WaitAsync();
        try
        {
            if (_failed is not null)
            {
                throw new InvalidOperationException("The gate environment didn't start; see the first test's failure.", _failed);
            }

            if (!_started)
            {
                try
                {
                    await StartCoreAsync();
                    _started = true;
                }
                catch (Exception e)
                {
                    _failed = e;
                    throw;
                }
            }
        }
        finally
        {
            _starting.Release();
        }
    }

    /// <summary>A fresh browser profile, signed in to HomePort as its Admin.</summary>
    public async Task<IPage> SignedInToHomePortAsync()
    {
        var context = await Browser.NewContextAsync(new BrowserNewContextOptions { IgnoreHTTPSErrors = true });
        context.SetDefaultTimeout(20_000);
        var page = await context.NewPageAsync();
        await page.GotoAsync($"https://{HomeHost}/signin?local=1");
        await page.FillAsync("#signin-username", HomePortAdmin);
        await page.FillAsync("#signin-password", HomePortPassword);
        await page.ClickAsync("form.hp-signin-form button[type=submit]");
        await page.WaitForURLAsync(url => !url.Contains("/signin", StringComparison.Ordinal));
        return page;
    }

    /// <summary>Sets gate app <c>rigging.example.test</c>'s Host-only cookie and its Public <c>/signin/oidc/</c> rule.</summary>
    public async Task ConfigureAppAsync(bool hostOnlyCookie, bool publicSignInPath)
    {
        var page = await SignedInToHomePortAsync();
        try
        {
            var app = await HomePortApiAsync(page, "GET", $"/api/admin/v1/gate/apps/{_appId}");
            var paths = publicSignInPath ? """[{ "prefix": "/signin/oidc", "access": "public" }]""" : "[]";
            await HomePortApiAsync(page, "PATCH", $"/api/admin/v1/gate/apps/{_appId}",
                // currentPassword: HomePort asks its Admin to confirm it's them before a change that lets more in.
                $$"""{ "hostOnlyCookie": {{(hostOnlyCookie ? "true" : "false")}}, "paths": {{paths}}, "currentPassword": "{{HomePortPassword}}" }""",
                ifMatch: app.ETag);
        }
        finally
        {
            await page.Context.CloseAsync();
        }
    }

    public async Task<string> HomePortLogsAsync() => _containers.Contains(HomePort) ? await Docker.LogsAsync(HomePort) : "";

    public async ValueTask DisposeAsync()
    {
        if (Browser is not null)
        {
            await Browser.CloseAsync();
        }

        _playwright?.Dispose();
        foreach (var container in _containers)
        {
            await Docker.RunAsync(["rm", "-f", "-v", container]);
        }

        if (_network)
        {
            await Docker.RunAsync(["network", "rm", Network]);
        }

        if (_idp is not null)
        {
            await _idp.DisposeAsync();
        }

        if (_rigging is not null)
        {
            await _rigging.DisposeAsync();
        }

        _certificate?.Dispose();
        _starting.Dispose();
        try
        {
            Directory.Delete(_files, recursive: true);
        }
        catch (IOException)
        {
            // A file still open on Windows; the temp folder gets cleaned eventually.
        }
    }

    private async Task StartCoreAsync()
    {
        if (!await Docker.AvailableAsync())
        {
            throw new InvalidOperationException("RIGGING_GATE_TESTS=1 needs Docker, and the docker command didn't answer.");
        }

        MakeFiles();
        await StartProviderAsync();
        StartRigging();
        await StartHomePortAsync();
        await StartBrowserAsync();
        await SetUpGateAsync();
    }

    /// <summary>One certificate for every host name (the browser is told to accept it), and the client secret.</summary>
    private void MakeFiles()
    {
        Directory.CreateDirectory(Path.Combine(_files, "certs"));
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Rigging gate tests", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(HomeHost);
        names.AddDnsName(RiggingHost);
        names.AddDnsName(IdpHost);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false));
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
        var pfx = created.Export(X509ContentType.Pkcs12, PfxPassword);
        File.WriteAllBytes(Path.Combine(_files, "certs", "tls.pfx"), pfx);
        _certificate = X509CertificateLoader.LoadPkcs12(pfx, PfxPassword);
        File.WriteAllText(Path.Combine(_files, "client-secret"), "gate test secret\n");
    }

    /// <summary>The provider's browser endpoints, at <c>https://idp.test:&lt;port&gt;</c>; discovery and tokens stay in memory.</summary>
    private async Task StartProviderAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(Bind, 0, listen => listen.UseHttps(_certificate!)));
        _idp = builder.Build();
        _idp.MapGet("/authorize", (HttpContext http) =>
            Results.Redirect(Entra.Authorize(new Uri($"https://{IdpHost}:{_idpPort}/authorize{http.Request.QueryString}"), "pairwise-sub-for-rigging")));
        _idp.MapGet("/logout", (HttpContext http) =>
        {
            Logouts.Enqueue(http.Request.QueryString.Value ?? "");
            var back = http.Request.Query["post_logout_redirect_uri"].ToString();
            return back == $"https://{RiggingHost}/signin" ? Results.Redirect(back) : Results.Text("Signed out at the provider.");
        });
        await _idp.StartAsync();
        _idpPort = Port(_idp.Services);

        Entra = new FakeOidcProvider($"https://login.microsoftonline.com/{Tenant}/v2.0", ClientId)
        {
            ExpectedSecret = "gate test secret",
            AuthorizationEndpoint = $"https://{IdpHost}:{_idpPort}/authorize",
            EndSessionEndpoint = $"https://{IdpHost}:{_idpPort}/logout",
            Claims = claims =>
            {
                claims["tid"] = Tenant;
                claims["oid"] = PersonObjectId;
                claims["roles"] = new[] { "Rigging.Admin" };
                claims["amr"] = new[] { "pwd", "mfa" };
                claims["preferred_username"] = "gate.person@example.test";
            },
        };
    }

    private void StartRigging()
    {
        var data = Path.Combine(_files, "rigging");
        var backchannel = new OidcBackchannel { Handler = new FakeOidcProviders(Entra) };
        _rigging = new RiggingOnKestrel(builder =>
        {
            const string p = "Rigging:SignIn:Providers:entra:";
            builder.UseSetting("Rigging:DataPath", data)
                .UseSetting("Rigging:PublicUrl", $"https://{RiggingHost}")
                .UseSetting("Rigging:FrameAncestors", $"https://{HomeHost}")
                .UseSetting("Rigging:SignIn:LocalNetworks", "any")
                .UseSetting(p + "Preset", "entra")
                .UseSetting(p + "Enabled", "true")
                .UseSetting(p + "Name", "Microsoft")
                .UseSetting(p + "TenantId", Tenant)
                .UseSetting(p + "ClientId", ClientId)
                .UseSetting(p + "ClientAuth", "secret")
                .UseSetting(p + "ClientSecretFile", Path.Combine(_files, "client-secret"))
                .UseSetting(p + "GroupMappings:Rigging.Admin", "admin")
                .ConfigureTestServices(services => services.AddSingleton(backchannel));
        });
        _rigging.UseKestrel(kestrel => kestrel.Listen(Bind, 0, listen => listen.UseHttps(_certificate!)));
        _rigging.StartServer();
        _riggingPort = Port(_rigging.Services);
    }

    private async Task StartHomePortAsync()
    {
        await Docker.CheckedAsync("network", "create", Network);
        _network = true;
        _containers.Add(HomePort);
        await Docker.CheckedAsync(
            "run", "-d", "--name", HomePort, "--network", Network,
            "--network-alias", HomeHost, "--network-alias", RiggingHost,
            "--add-host", "host.docker.internal:host-gateway",
            "-v", Path.Combine(_files, "certs") + ":/certs:ro",
            "-e", "ASPNETCORE_URLS=https://+:443",
            "-e", "ASPNETCORE_Kestrel__Certificates__Default__Path=/certs/tls.pfx",
            "-e", "ASPNETCORE_Kestrel__Certificates__Default__Password=" + PfxPassword,
            "-e", $"HomePort__PublicUrl=https://{HomeHost}",
            // A shared cookie over both hosts, so the app can also be tried with its Host-only cookie off.
            "-e", "HomePort__CookieDomain=.example.test",
            "-e", "HomePort__Setup__Enabled=false",
            HomePortImage);

        for (var i = 0; ; i++)
        {
            var logs = await Docker.RunAsync(["logs", HomePort]);
            if ((logs.Output + logs.Error).Contains("Now listening on", StringComparison.Ordinal))
            {
                break;
            }

            if (i == 90)
            {
                throw new InvalidOperationException("HomePort didn't start: " + await Docker.LogsAsync(HomePort));
            }

            await Task.Delay(1000);
        }

        await Docker.CheckedWithInputAsync(HomePortPassword + "\n",
            "exec", "-i", HomePort, "dotnet", "HomePort.Web.dll", "admin", "create-admin", HomePortAdmin);
    }

    private async Task StartBrowserAsync()
    {
        _containers.Add(BrowserContainer);
        await Docker.CheckedAsync(
            "run", "-d", "--init", "--name", BrowserContainer, "--network", Network,
            "--add-host", IdpHost + ":host-gateway",
            "-p", "127.0.0.1::3000",
            PlaywrightImage,
            "npx", "-y", "playwright@" + PlaywrightVersion, "run-server", "--port", "3000", "--host", "0.0.0.0");
        var published = await Docker.CheckedAsync("port", BrowserContainer, "3000/tcp");
        var endpoint = "ws://" + published.Split('\n')[0].Trim() + "/";

        _playwright = await Microsoft.Playwright.Playwright.CreateAsync();
        for (var i = 0; ; i++)
        {
            try
            {
                Browser = await _playwright.Chromium.ConnectAsync(endpoint, new BrowserTypeConnectOptions { Timeout = 10_000 });
                return;
            }
            catch (PlaywrightException) when (i < 30)
            {
                // npx fetches the server first.
                await Task.Delay(3000);
            }
            catch (PlaywrightException e)
            {
                throw new InvalidOperationException("The browser container didn't answer: " + await Docker.LogsAsync(BrowserContainer), e);
            }
        }
    }

    /// <summary>Turns the gate on and puts Rigging behind it, through HomePort's admin API as its signed-in Admin.</summary>
    private async Task SetUpGateAsync()
    {
        var page = await SignedInToHomePortAsync();
        try
        {
            var settings = await HomePortApiAsync(page, "GET", "/api/admin/v1/gate/settings");
            await HomePortApiAsync(page, "PUT", "/api/admin/v1/gate/settings", """{ "proxyEnabled": true }""", ifMatch: settings.ETag);
            var file = JsonSerializer.Serialize(new
            {
                // HomePort takes it out of the file: its Admin confirming it's them before an import that opens a way in.
                currentPassword = HomePortPassword,
                format = "homeport-gate/1.1",
                apps = new[]
                {
                    new
                    {
                        host = RiggingHost,
                        upstream = $"https://host.docker.internal:{_riggingPort}",
                        mode = "gate",
                        group = "anyone signed in",
                        acceptAnyCertificate = true,
                        allowLocalBackend = true,
                        preserveHost = true,
                        enabled = true,
                        hostOnlyCookie = true,
                    },
                },
            });
            await HomePortApiAsync(page, "POST", "/api/admin/v1/gate/import?preview=false", file, idempotencyKey: "rigging-gate-" + _id);
            var apps = await HomePortApiAsync(page, "GET", "/api/admin/v1/gate/apps");
            _appId = JsonElement.Parse(apps.Body).GetProperty("items").EnumerateArray()
                .Single(a => a.GetProperty("host").GetString() == RiggingHost).GetProperty("id").GetInt32();
        }
        finally
        {
            await page.Context.CloseAsync();
        }
    }

    private sealed record ApiAnswer(int Status, string? ETag, string Body);

    /// <summary>
    /// A call to HomePort's admin API from its own page, with the Admin's session cookie and the antiforgery token that
    /// a session's writes need (read from one of HomePort's pages).
    /// </summary>
    private static async Task<ApiAnswer> HomePortApiAsync(IPage page, string method, string path, string? body = null, string? ifMatch = null, string? idempotencyKey = null)
    {
        var answer = await page.EvaluateAsync<JsonElement>(
            """
            async ([method, path, body, ifMatch, idempotencyKey]) => {
              let token = '';
              for (const source of ['/account/security', '/account', '/admin', '/']) {
                const html = await (await fetch(source, { credentials: 'same-origin' })).text();
                const found = html.match(/name="__RequestVerificationToken" value="([^"]+)"/);
                if (found) { token = found[1]; break; }
              }
              const headers = { 'RequestVerificationToken': token };
              if (body !== null) headers['Content-Type'] = 'application/json';
              if (ifMatch !== null) headers['If-Match'] = ifMatch;
              if (idempotencyKey !== null) headers['Idempotency-Key'] = idempotencyKey;
              const response = await fetch(path, { method, headers, body: body ?? undefined, credentials: 'same-origin' });
              return { status: response.status, etag: response.headers.get('etag'), body: await response.text() };
            }
            """,
            new object?[] { method, path, body, ifMatch, idempotencyKey });
        var result = new ApiAnswer(answer.GetProperty("status").GetInt32(), answer.GetProperty("etag").GetString(), answer.GetProperty("body").GetString() ?? "");
        return result.Status is >= 200 and < 300
            ? result
            : throw new InvalidOperationException($"HomePort answered {method} {path} with {result.Status}: {Shorten(result.Body)}");
    }

    private static string Shorten(string text) => text.Length <= 600 ? text : text[..600];

    private static int Port(IServiceProvider services)
    {
        var address = services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        return int.Parse(PortPattern().Match(address).Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
    }

    [GeneratedRegex(@":(\d+)/?$")]
    private static partial Regex PortPattern();

    private sealed class RiggingOnKestrel(Action<IWebHostBuilder> configure) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder) => configure(builder);
    }
}
