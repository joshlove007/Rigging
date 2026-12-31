using System.Diagnostics;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

/// <summary>
/// Where a Dock host may send Rigging's frame (protocol §8.1, Rigging's own list, #129): the pages that take a password
/// or make credentials only for a host with full-app framing (§12.2), and never sign-in, sign-out, framing, pairing or a
/// link that acts by itself. js/dock-paths.js decides it, run here in Node as the browser runs it.
/// </summary>
public sealed class DockNavigateTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    private const string Origin = "https://rigging.example.com";

    public static TheoryData<string, bool, bool> Cases => new()
    {
        // 1. The pages full-app framing covers: only with it.
        { "/settings/tokens", true, true },
        { "/settings/tokens", false, false },
        { "/settings/sign-in/local", true, true },
        { "/settings/sign-in/local", false, false },
        { "/settings/users", true, true },
        { "/settings/users", false, false },
        { "/settings/alerts", true, true },
        { "/settings/alerts", false, false },
        { "/account", true, true },
        { "/account", false, false },
        { "/Settings/Sign%2Din", false, false },
        { "/settings/users/", false, false },
        // However the path is written: doubled or encoded slashes, and letters the server reads as another.
        { "/settings//users", false, false },
        { "/settings%2F%2Fusers", false, false },
        { "/settings%5Cusers", false, false },
        { "/\u017Fettings/users", false, false },
        { "/settings/u%C5%BFers", false, false },
        { "/\u017Fignout", true, false },
        { "/apps?re\u017Fult=linked", true, false },
        { "/apps%2F..%2Fsettings/users", false, false },
        { "/apps/..%2Fsettings%2Fusers", false, false },
        { "/settings/users/..%2F..%2Fapps", false, false },
        { "/apps/%2E%2E%2Fsignout", true, false },
        { "/apps%2F%2E%2Fx", true, false },
        // Everything else, either way.
        { "/apps", false, true },
        { "/settings", false, true },
        { "/settings/usersx", false, true },
        // 2. Never: pairing and the framing decision, sign-out, and links that act or open a dialog by themselves.
        { "/connect/dock", true, false },
        { "/connect/dock/answer", true, false },
        { "/settings/address", true, false },
        { "/signout", true, false },
        { "/apps?do=rig", true, false },
        { "/apps?DO=rig", true, false },
        { "/account?result=linked", true, false },
        { "/settings/tokens?do=create", true, false },
        // 4. Sign-in and its links stay blocked, full-app or not.
        { "/signin", true, false },
        { "/signin/reset?token=x", true, false },
        { "/signin/register", true, false },
        { "/SIGNIN", true, false },
        // §9 still applies.
        { "//evil.example.com/apps", true, false },
        { "/\\evil.example.com", true, false },
        { "https://evil.example.com/apps", true, false },
    };

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task A_host_may_send_the_frame_only_where_Rigging_allows(string path, bool fullApp, bool allowed)
    {
        var results = await RunAsync([(path, fullApp)]);
        Assert.Equal(allowed, Assert.Single(results));
    }

    /// <summary>3. Host navigation goes through Rigging's own routing, so its checks still run there.</summary>
    [Fact]
    public async Task Host_navigation_never_skips_Rigging_s_own_checks()
    {
        using var client = Client(fixture.App);
        var code = await client.GetStringAsync(new Uri("/js/dock.js", UriKind.Relative), Ct);
        // The only ways it moves: Blazor's router or a normal page load, with the full-app choice for the host that
        // answered the handshake, never a host's word for it.
        Assert.Contains("window.Blazor.navigateTo(target)", code, StringComparison.Ordinal);
        Assert.Contains("location.assign(target)", code, StringComparison.Ordinal);
        Assert.Contains("allowedFor(path, location.origin, host !== null && fullAppHosts.includes(host))", code, StringComparison.Ordinal);

        // Sent to Users without a Rigging session, the frame gets the normal refusal: the sign-in page.
        using var anonymous = fixture.App.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        using var users = await anonymous.GetAsync(new Uri("/settings/users", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.Redirect, users.StatusCode);
        Assert.StartsWith("/signin", users.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    private async Task<bool[]> RunAsync(IReadOnlyList<(string Path, bool FullApp)> cases)
    {
        using var client = Client(fixture.App);
        var module = await client.GetStringAsync(new Uri("/js/dock-paths.js", UriKind.Relative), Ct);
        var folder = Directory.CreateTempSubdirectory("rigging-dock-paths-");
        try
        {
            await File.WriteAllTextAsync(Path.Combine(folder.FullName, "dock-paths.mjs"), module, Ct);
            var input = JsonSerializer.Serialize(cases.Select(c => new object[] { c.Path, c.FullApp }));
            await File.WriteAllTextAsync(Path.Combine(folder.FullName, "run.mjs"),
                "import { allowedPath } from './dock-paths.mjs';\n" +
                $"const cases = {input};\n" +
                $"console.log(JSON.stringify(cases.map(([p, f]) => allowedPath(p, '{Origin}', f) !== null)));\n", Ct);
            var start = new ProcessStartInfo("node", "run.mjs")
            {
                WorkingDirectory = folder.FullName, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
            };
            using var node = Process.Start(start) ?? throw new InvalidOperationException("Node didn't start.");
            var output = await node.StandardOutput.ReadToEndAsync(Ct);
            var error = await node.StandardError.ReadToEndAsync(Ct);
            await node.WaitForExitAsync(Ct);
            Assert.True(node.ExitCode == 0, error);
            return JsonSerializer.Deserialize<bool[]>(output)!;
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }
}
