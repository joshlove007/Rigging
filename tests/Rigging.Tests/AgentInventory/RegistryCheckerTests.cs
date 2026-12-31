using System.Net;
using System.Text;
using Rigging.Agent.Inventory;
using Rigging.Contracts;

namespace Rigging.Tests.AgentInventory;

public sealed class RegistryCheckerTests
{
    private static readonly string Old = "sha256:" + new string('a', 64);
    private static readonly string New = "sha256:" + new string('b', 64);

    [Theory]
    [InlineData("nginx", "registry-1.docker.io", "library/nginx", "latest")]
    [InlineData("docker.io/nginx:1.27", "registry-1.docker.io", "library/nginx", "1.27")]
    [InlineData("example/app:2", "registry-1.docker.io", "example/app", "2")]
    [InlineData("lscr.io/linuxserver/sonarr:4", "lscr.io", "linuxserver/sonarr", "4")]
    [InlineData("ghcr.io/example/app:v1.2.3", "ghcr.io", "example/app", "v1.2.3")]
    [InlineData("registry.example.com:5000/team/app", "registry.example.com:5000", "team/app", "latest")]
    public void Image_names_split_into_registry_repository_and_tag(string reference, string host, string repository, string tag) =>
        Assert.Equal(new RegistryImage(host, repository, tag), RegistryImage.Parse(reference));

    [Theory]
    [InlineData("nginx@sha256:aaaa")]
    [InlineData("Example/App")]
    [InlineData("example.com/../app")]
    [InlineData("example.com/app:bad tag")]
    [InlineData("")]
    public void Pinned_or_odd_names_are_not_checked(string reference) => Assert.Null(RegistryImage.Parse(reference));

    [Fact]
    public async Task A_newer_digest_under_the_tag_is_an_update_found_with_an_anonymous_token()
    {
        var registry = new FakeRegistry { Digest = New };
        using var checker = new RegistryChecker(registry, new Clock());

        var report = await checker.CheckAsync([new ImageInfo("example.com/team/app:1", Old)], force: false, Ct);

        var image = Assert.Single(report.Images);
        Assert.Equal(ImageUpdateStates.Available, image.State);
        Assert.Equal((Old, New), (image.Local, image.Remote));

        // HEAD, refused, an anonymous token for this one repository, HEAD again with it. Nothing else, and all HTTPS.
        Assert.Equal(["HEAD https://example.com/v2/team/app/manifests/1", "GET https://auth.example.com/token", "HEAD https://example.com/v2/team/app/manifests/1"],
            registry.Requests.Select(r => $"{r.Method} {r.Url.GetLeftPart(UriPartial.Path)}"));
        var token = registry.Requests[1];
        Assert.Contains("scope=repository%3Ateam%2Fapp%3Apull", token.Url.Query, StringComparison.Ordinal);
        Assert.Contains("service=registry.example.com", token.Url.Query, StringComparison.Ordinal);
        Assert.Null(token.Authorization);
        Assert.Equal("Bearer pull-token", registry.Requests[2].Authorization);
        Assert.Contains("application/vnd.oci.image.index.v1+json", registry.Requests[2].Accept, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_same_digest_is_up_to_date()
    {
        var registry = new FakeRegistry { Digest = Old };
        using var checker = new RegistryChecker(registry, new Clock());

        var report = await checker.CheckAsync([new ImageInfo("example.com/team/app:1", Old)], force: false, Ct);

        Assert.Equal(ImageUpdateStates.Current, Assert.Single(report.Images).State);
    }

    [Fact]
    public async Task Each_image_is_asked_at_most_every_six_hours_or_ten_minutes_when_asked_to_check_now()
    {
        var registry = new FakeRegistry { Digest = New, Anonymous = true };
        var clock = new Clock();
        using var checker = new RegistryChecker(registry, clock);
        ImageInfo[] images = [new("example.com/team/app:1", Old), new("example.com/team/app:1", Old)];

        await checker.CheckAsync(images, force: false, Ct);
        Assert.Single(registry.Requests);

        clock.Advance(TimeSpan.FromMinutes(5));
        await checker.CheckAsync(images, force: true, Ct);
        clock.Advance(TimeSpan.FromHours(5));
        await checker.CheckAsync(images, force: false, Ct);
        Assert.Single(registry.Requests);

        clock.Advance(TimeSpan.FromMinutes(6));
        await checker.CheckAsync(images, force: true, Ct);
        Assert.Equal(2, registry.Requests.Count);
        clock.Advance(TimeSpan.FromHours(6));
        await checker.CheckAsync(images, force: false, Ct);
        Assert.Equal(3, registry.Requests.Count);
    }

    [Fact]
    public async Task A_registry_that_says_too_many_requests_is_left_alone_until_it_said()
    {
        var registry = new FakeRegistry { Digest = New, Anonymous = true, Status = HttpStatusCode.TooManyRequests, RetryAfter = TimeSpan.FromHours(2) };
        var clock = new Clock();
        using var checker = new RegistryChecker(registry, clock);
        ImageInfo[] images = [new("example.com/team/app:1", Old), new("example.com/team/other:1", Old)];

        var first = await checker.CheckAsync(images, force: true, Ct);
        Assert.All(first.Images, i => Assert.Equal(ImageUpdateStates.Limited, i.State));
        // The second image on the same registry isn't asked once the first was told to wait.
        Assert.Single(registry.Requests);

        clock.Advance(TimeSpan.FromMinutes(90));
        await checker.CheckAsync(images, force: true, Ct);
        Assert.Single(registry.Requests);

        registry.Status = HttpStatusCode.OK;
        clock.Advance(TimeSpan.FromMinutes(31));
        var later = await checker.CheckAsync(images, force: true, Ct);
        Assert.All(later.Images, i => Assert.Equal(ImageUpdateStates.Available, i.State));
    }

    [Fact]
    public async Task Pinned_images_and_images_without_a_registry_digest_ask_no_one()
    {
        var registry = new FakeRegistry { Digest = New };
        using var checker = new RegistryChecker(registry, new Clock());

        var report = await checker.CheckAsync([new ImageInfo($"example.com/team/app@{Old}", Old), new ImageInfo("example.com/team/built-here:1", null)], force: false, Ct);

        Assert.Equal([ImageUpdateStates.Pinned, ImageUpdateStates.Unknown], report.Images.Select(i => i.State));
        Assert.Empty(registry.Requests);
    }

    [Fact]
    public async Task A_token_address_that_isnt_https_is_never_called()
    {
        var registry = new FakeRegistry { Digest = New, Realm = "http://auth.example.com/token" };
        using var checker = new RegistryChecker(registry, new Clock());

        var report = await checker.CheckAsync([new ImageInfo("example.com/team/app:1", Old)], force: false, Ct);

        Assert.Equal(ImageUpdateStates.SignIn, Assert.Single(report.Images).State);
        Assert.Equal(["HEAD"], registry.Requests.Select(r => r.Method));
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed record Seen(string Method, Uri Url, string? Authorization, string Accept)
    {
        public bool AllowLocal { get; init; }
    }

    [Fact]
    public async Task A_token_realm_on_another_host_may_not_be_local_but_one_on_the_registrys_own_host_may()
    {
        var registry = new FakeRegistry { Digest = New };
        using var checker = new RegistryChecker(registry, new Clock());
        await checker.CheckAsync([new ImageInfo("example.com/team/app:1", Old)], force: false, Ct);
        Assert.Equal([true, false, true], registry.Requests.Select(r => r.AllowLocal));

        var lan = new FakeRegistry { Digest = New, Realm = "https://registry.example.com:5001/token" };
        using var lanChecker = new RegistryChecker(lan, new Clock());
        await lanChecker.CheckAsync([new ImageInfo("registry.example.com:5000/team/app:1", Old)], force: false, Ct);
        Assert.Equal([true, true, true], lan.Requests.Select(r => r.AllowLocal));
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.0.0.1")]
    [InlineData("192.168.1.10")]
    [InlineData("169.254.169.254")]
    [InlineData("100.64.0.1")]
    [InlineData("[::1]")]
    [InlineData("[fd00::1]")]
    [InlineData("[fe80::1]")]
    [InlineData("[::ffff:127.0.0.1]")]
    public async Task The_address_dialled_is_refused_when_local_unless_it_is_the_registry(string host)
    {
        using var handler = RegistryHttp.CreateHandler();
        using var http = new HttpClient(handler, disposeHandler: false);
        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://{host}:9/token").AllowLocal(false);
        var refused = await Assert.ThrowsAnyAsync<HttpRequestException>(() => http.SendAsync(request, Ct));
        Assert.True(RegistryHttp.IsRefused(refused));
        Assert.False(handler.UseCookies);
        Assert.False(handler.AllowAutoRedirect);
    }

    [Fact]
    public async Task The_registry_itself_may_be_on_this_host()
    {
        using var handler = RegistryHttp.CreateHandler();
        using var http = new HttpClient(handler, disposeHandler: false);
        using var request = new HttpRequestMessage(HttpMethod.Head, "https://127.0.0.1:9/v2/").AllowLocal(true);
        // Nothing listens on port 9: it's dialled and fails to connect, rather than being refused before.
        var failed = await Assert.ThrowsAnyAsync<HttpRequestException>(() => http.SendAsync(request, Ct));
        Assert.False(RegistryHttp.IsRefused(failed));
        Assert.True(RegistryHttp.IsLocal(IPAddress.Parse("::ffff:10.1.2.3")));
        Assert.False(RegistryHttp.IsLocal(IPAddress.Parse("203.0.113.7")));
    }

    [Fact]
    public async Task A_bare_image_id_asks_no_registry()
    {
        var registry = new FakeRegistry { Digest = New };
        using var checker = new RegistryChecker(registry, new Clock());
        var report = await checker.CheckAsync([new ImageInfo("sha256:" + new string('c', 64), Old)], force: false, Ct);
        Assert.Equal(ImageUpdateStates.Unknown, Assert.Single(report.Images).State);
        Assert.Empty(registry.Requests);
        Assert.Null(RegistryImage.Parse("sha256:" + new string('c', 64)));
    }

    [Fact]
    public async Task A_registry_that_cant_be_reached_is_asked_once_a_run()
    {
        var registry = new FakeRegistry { Down = true };
        using var checker = new RegistryChecker(registry, new Clock());
        var report = await checker.CheckAsync(
            [new ImageInfo("example.com/team/app:1", Old), new ImageInfo("example.com/team/other:1", Old)], force: false, Ct);
        Assert.All(report.Images, i => Assert.Equal(ImageUpdateStates.Unreachable, i.State));
        Assert.Single(registry.Requests);
    }

    [Fact]
    public async Task A_run_stops_at_its_time_limit()
    {
        var registry = new FakeRegistry { Delay = TimeSpan.FromSeconds(30) };
        using var checker = new RegistryChecker(registry, new Clock()) { Limit = TimeSpan.FromMilliseconds(200) };
        var started = System.Diagnostics.Stopwatch.StartNew();
        var report = await checker.CheckAsync(
            [new ImageInfo("example.com/team/app:1", Old), new ImageInfo("other.example.com/team/app:1", Old)], force: false, Ct);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(10));
        Assert.Equal(2, report.Images.Count);
        Assert.Contains("ran out of time", report.Images[1].Message, StringComparison.Ordinal);
        Assert.Single(registry.Requests);
    }

    private sealed class FakeRegistry : HttpMessageHandler
    {
        public string Digest { get; set; } = "";
        public bool Anonymous { get; set; }
        public string Realm { get; set; } = "https://auth.example.com/token";
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        public TimeSpan? RetryAfter { get; set; }
        public bool Down { get; set; }
        public TimeSpan? Delay { get; set; }
        public List<Seen> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(new Seen(request.Method.Method, request.RequestUri!, request.Headers.Authorization?.ToString(), request.Headers.Accept.ToString())
            {
                AllowLocal = RegistryHttp.AllowsLocal(request),
            });
            if (Down)
            {
                throw new HttpRequestException("down");
            }

            if (Delay is { } delay)
            {
                return Task.Delay(delay, cancellationToken).ContinueWith<HttpResponseMessage>(_ => throw new OperationCanceledException(), TaskScheduler.Default);
            }
            if (request.RequestUri!.AbsolutePath.EndsWith("/token", StringComparison.Ordinal))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"token":"pull-token","expires_in":300}""", Encoding.UTF8, "application/json") });
            }

            if (!Anonymous && request.Headers.Authorization?.ToString() != "Bearer pull-token")
            {
                var refused = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                refused.Headers.TryAddWithoutValidation("WWW-Authenticate", $"Bearer realm=\"{Realm}\",service=\"registry.example.com\",scope=\"repository:x:pull\"");
                return Task.FromResult(refused);
            }

            var answer = new HttpResponseMessage(Status);
            if (RetryAfter is { } wait)
            {
                answer.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(wait);
            }

            if (Status == HttpStatusCode.OK)
            {
                answer.Headers.TryAddWithoutValidation("Docker-Content-Digest", Digest);
            }

            return Task.FromResult(answer);
        }
    }

    private sealed class Clock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 31, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }
}
