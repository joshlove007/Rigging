using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Rigging.Web.Auth;
using Rigging.Web.Hosting;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.WebAuth;

public sealed class RedirectAndThrottleTests(RiggingFactory factory) : IClassFixture<RiggingFactory>
{
    [Theory]
    [InlineData("/.//evil.example")]
    [InlineData("/x/..//evil.example")]
    [InlineData("/x/.././/evil.example/")]
    [InlineData("/\\evil.example")]
    [InlineData("//evil.example")]
    [InlineData("%2F%2Fevil.example")]
    [InlineData("https://evil.example")]
    [InlineData("/./signin/code")]
    [InlineData("")]
    [InlineData(null)]
    public void Return_url_that_leaves_the_site_goes_home(string? url) => Assert.Equal("/", SignInPaths.LocalOrHome(url));

    [Theory]
    [InlineData("/apps", "/apps")]
    [InlineData("/apps?x=1", "/apps?x=1")]
    [InlineData("/a/./b/../c", "/a/c")]
    [InlineData("/%2F%2Fevil.example", "/%2F%2Fevil.example")]
    public void Local_return_url_is_kept_normalised(string url, string expected) => Assert.Equal(expected, SignInPaths.LocalOrHome(url));

    [Theory]
    [InlineData("https://localhost//evil.example", "/evil.example")]
    [InlineData("https://localhost/\\evil.example", "/evil.example")]
    [InlineData("//evil.example", "/evil.example")]
    [InlineData("/\\evil.example", "/evil.example")]
    [InlineData("https://localhost/apps?x=1", "/apps?x=1")]
    [InlineData("https://other.example/apps", null)]
    [InlineData("/apps", null)]
    public void Redirects_never_point_at_another_site(string location, string? expected)
    {
        var request = new DefaultHttpContext().Request;
        request.Scheme = "https";
        request.Host = new HostString("localhost");

        Assert.Equal(expected, RelativeRedirects.Rewrite(request, location));
    }

    [Fact]
    public async Task Signed_in_admin_with_a_dot_segment_return_url_stays_on_the_site()
    {
        var (admin, _) = await CreateAdminAsync(factory, "redirected");
        var token = await AddSessionAsync(factory, admin.Id);
        using var client = Client(factory, cookies: false);

        using var response = await GetWithSessionAsync(client, "/signin?returnUrl=%2F.%2F%2Fevil.example", token);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/", response.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Full_sign_in_with_a_dot_segment_return_url_stays_on_the_site()
    {
        var (_, secret) = await CreateAdminAsync(factory, "redirected-too");
        using var client = Client(factory);

        using var password = await PostFormAsync(client, "/signin?returnUrl=%2Fx%2F..%2F%2Fevil.example", "signin",
            new() { ["UserName"] = "redirected-too", ["Password"] = Password });
        using var code = await PostFormAsync(client, SignInPaths.Code, "signin-code", new() { ["Code"] = CodeNow(secret) });

        Assert.Equal(HttpStatusCode.Redirect, code.StatusCode);
        Assert.Equal("/", code.Headers.Location?.OriginalString);
    }

    [Fact]
    public void Failures_lock_one_address_and_user_name_but_not_the_user_everywhere()
    {
        var throttle = new SignInThrottle();
        var attacker = Request("203.0.113.9");
        var owner = Request("198.51.100.4");

        for (var i = 0; i < 5; i++)
        {
            Assert.NotNull(throttle.StartPassword(attacker, "josh", true));
        }

        Assert.Null(throttle.StartPassword(attacker, "josh", true));
        Assert.Null(throttle.StartPassword(attacker, "JOSH ", true));
        Assert.NotNull(throttle.StartPassword(attacker, "someone-else", true));
        Assert.NotNull(throttle.StartPassword(owner, "josh", true));
    }

    [Fact]
    public void Successful_attempts_do_not_count()
    {
        var throttle = new SignInThrottle();
        var owner = Request("198.51.100.4");

        for (var i = 0; i < 20; i++)
        {
            var attempt = throttle.StartPassword(owner, "josh", true);
            Assert.NotNull(attempt);
            attempt.Succeeded();
        }
    }

    [Fact]
    public void Codes_have_their_own_budget_per_user_name()
    {
        var throttle = new SignInThrottle();
        for (var i = 0; i < 6; i++)
        {
            Assert.NotNull(throttle.StartCode("josh"));
        }

        Assert.Null(throttle.StartCode("josh"));
        Assert.NotNull(throttle.StartCode("someone-else"));
        Assert.NotNull(throttle.StartPassword(Request("198.51.100.4"), "josh", true));
    }

    [Fact]
    public void Attempts_in_flight_hold_their_place()
    {
        var throttle = new SignInThrottle();
        var attacker = Request("203.0.113.9");

        var started = Enumerable.Range(0, 50).AsParallel().Select(_ => throttle.StartPassword(attacker, "josh", true)).Count(a => a is not null);

        Assert.Equal(5, started);
    }

    [Fact]
    public async Task Https_public_url_without_trusted_proxies_warns_at_startup()
    {
        var logs = new CapturingLoggerProvider();
        using var warned = factory.WithWebHostBuilder(b => b
            .UseSetting(PublicUrl.Setting, "https://rigging.example.com:8443")
            .ConfigureLogging(l => l.AddProvider(logs)));

        using var client = warned.CreateClient();
        using var response = await client.GetAsync(new Uri("/healthz", UriKind.Relative), Ct);

        Assert.Contains(logs.Messages, m => m.Contains("Rigging:TrustedProxies is empty", StringComparison.Ordinal));
    }

    private sealed class CapturingLoggerProvider : ILoggerProvider, ILogger
    {
        public System.Collections.Concurrent.ConcurrentBag<string> Messages { get; } = [];

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
            {
                Messages.Add(formatter(state, exception));
            }
        }

        public void Dispose()
        {
        }
    }

    private static DefaultHttpContext Request(string address)
    {
        var http = new DefaultHttpContext();
        http.Connection.RemoteIpAddress = IPAddress.Parse(address);
        return http;
    }
}
