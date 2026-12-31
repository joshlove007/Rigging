using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Rigging.Agent.Edge;

namespace Rigging.Tests.Engine;

/// <summary>
/// The real Caddy, run from the Compose file and configuration the agent writes. CI sets <c>RIGGING_EDGE_TESTS</c> on
/// Linux; it needs Docker and pulls the pinned image.
/// </summary>
public sealed class EdgeDockerTests
{
    private const string Name = "app.example.com";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Caddy_runs_as_Rigging_deploys_it()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("RIGGING_EDGE_TESTS") == "1" && OperatingSystem.IsLinux(),
            "Runs on CI, with Docker.");

        var folder = Directory.CreateTempSubdirectory("rigging-edge-").FullName;
        using var backend = new HttpListener();
        var backendPort = FreePort();
        backend.Prefixes.Add($"http://*:{backendPort}/");
        backend.Start();
        var serving = EchoAsync(backend);
        var compose = Path.Combine(folder, "compose.yaml");
        try
        {
            foreach (var part in new[] { "config", "certs", "admin" })
            {
                Directory.CreateDirectory(Path.Combine(folder, part));
            }

            var record = new EdgeRecord(18443, 18080, 18481, EdgeConfig.Image, null, true,
                [new("app.example.com", "http", "localhost", backendPort, "", Front: true, CertificateFile: "app")]);
            var first = WriteCertificate(folder);
            var config = EdgeConfig.Caddy(record).ToJsonString();
            await File.WriteAllTextAsync(Path.Combine(folder, "config", "caddy.json"), config, Ct);
            var user = (await RunAsync("id", "-u")).Trim();
            await File.WriteAllTextAsync(compose, EdgeConfig.Compose(record, folder, user), Ct);
            await RunAsync("docker", "compose", "-p", "rigging-edge-test", "-f", compose, "up", "-d");

            var admin = new CaddyAdmin(Path.Combine(folder, "admin", "admin.sock"));
            await AnswersAsync(admin, compose);

            var (through, served) = await GetAsync($"https://{Name}:18443/a?b=1", 18443);
            var body = await through.Content.ReadAsStringAsync(Ct);
            Assert.Equal(HttpStatusCode.OK, through.StatusCode);
            Assert.Equal(first, served);
            Assert.Contains($"Host={Name}:18443\n", body, StringComparison.Ordinal);
            Assert.Contains("X-Forwarded-Proto=https\n", body, StringComparison.Ordinal);
            Assert.DoesNotContain("Remote-", body, StringComparison.Ordinal);
            Assert.DoesNotContain("admin-says-the-visitor", body, StringComparison.Ordinal);

            var (redirect, _) = await GetAsync($"http://{Name}/a?b=1", 18080);
            Assert.Equal(HttpStatusCode.PermanentRedirect, redirect.StatusCode);
            Assert.Equal($"https://{Name}:18443/a?b=1", redirect.Headers.Location!.OriginalString);

            var (front, _) = await GetAsync($"http://{Name}/", 18481);
            Assert.Equal(HttpStatusCode.OK, front.StatusCode);
            Assert.Contains("X-Forwarded-Proto=https\n", await front.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);

            var (unknown, _) = await GetAsync("http://other.example.com/", 18481);
            Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);

            // The same configuration again reads the certificate files again, which renewal relies on.
            var second = WriteCertificate(folder);
            Assert.True(await admin.LoadAsync(config, Ct));
            Assert.Equal(second, (await GetAsync($"https://{Name}:18443/", 18443)).Certificate);

            // Caddy's own folders are its to write, or it can't keep its storage.
            await RunAsync("docker", "compose", "-p", "rigging-edge-test", "-f", compose, "exec", "-T", "caddy",
                "touch", "/data/caddy/probe", "/config/caddy/probe");

            var listening = await RunAsync("docker", "compose", "-p", "rigging-edge-test", "-f", compose, "exec", "-T", "caddy",
                "netstat", "-lnt");
            Assert.Contains("8443", listening, StringComparison.Ordinal);
            Assert.DoesNotContain("2019", listening, StringComparison.Ordinal);

            // Killed, it leaves its socket behind, and must still start.
            await RunAsync("docker", "compose", "-p", "rigging-edge-test", "-f", compose, "kill");
            await RunAsync("docker", "compose", "-p", "rigging-edge-test", "-f", compose, "up", "-d");
            await AnswersAsync(admin, compose);
        }
        finally
        {
            if (File.Exists(compose))
            {
                await RunAsync("docker", "compose", "-p", "rigging-edge-test", "-f", compose, "down", "--timeout", "5");
            }

            backend.Stop();
            await serving;
            Directory.Delete(folder, recursive: true);
        }
    }

    private static async Task AnswersAsync(CaddyAdmin admin, string compose)
    {
        for (var attempt = 0; !await admin.AnswersAsync(Ct); attempt++)
        {
            if (attempt == 30)
            {
                Assert.Fail(await RunAsync("docker", "compose", "-p", "rigging-edge-test", "-f", compose, "logs"));
            }

            await Task.Delay(1000, Ct);
        }
    }

    private static string WriteCertificate(string folder)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=" + Name, key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(Name);
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        File.WriteAllText(Path.Combine(folder, "certs", "app.key"), key.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(Path.Combine(folder, "certs", "app.crt"), certificate.ExportCertificatePem());
        return certificate.Thumbprint;
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    // Answers with the headers it got, one "Name=value" line each.
    private static async Task EchoAsync(HttpListener backend)
    {
        try
        {
            while (true)
            {
                var context = await backend.GetContextAsync();
                var headers = context.Request.Headers;
                var text = string.Concat(headers.AllKeys.Select(k => $"{k}={headers[k]}\n"));
                var bytes = System.Text.Encoding.UTF8.GetBytes(text);
                context.Response.ContentLength64 = bytes.Length;
                await context.Response.OutputStream.WriteAsync(bytes);
                context.Response.Close();
            }
        }
        catch (Exception e) when (e is HttpListenerException or ObjectDisposedException or InvalidOperationException)
        {
            // Stopped.
        }
    }

    // A request to the published port on this computer, with headers only a gate should be able to send.
    private static async Task<(HttpResponseMessage Response, string? Certificate)> GetAsync(string url, int port)
    {
        string? served = null;
        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectCallback = async (_, ct) =>
            {
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(IPAddress.Loopback, port, ct);
                return new NetworkStream(socket, ownsSocket: true);
            },
            SslOptions = new SslClientAuthenticationOptions
            {
                // The test's own certificate: which one was served is what's checked.
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                {
                    served = (certificate as X509Certificate2)?.Thumbprint;
                    return served is not null;
                },
            },
        };
        using var client = new HttpClient(handler);
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Add("Remote-User", "admin-says-the-visitor");
        request.Headers.Add("Remote-Groups", "admins");
        request.Headers.Add("X-Authentik-Username", "admin-says-the-visitor");
        request.Headers.Add("X-Real-IP", "203.0.113.9");
        var response = await client.SendAsync(request, HttpCompletionOption.ResponseContentRead, Ct);
        return (response, served);
    }

    private static async Task<string> RunAsync(string program, params string[] args)
    {
        using var process = Process.Start(new ProcessStartInfo(program, args)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        var output = process.StandardOutput.ReadToEndAsync(Ct);
        var error = process.StandardError.ReadToEndAsync(Ct);
        await process.WaitForExitAsync(Ct);
        Assert.True(process.ExitCode == 0, $"{program} {string.Join(' ', args)}: {await error}");
        return await output;
    }
}
