using System.Net;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.HomePort;

namespace Rigging.Tests.Status;

public sealed class HomePortClientTests
{
    private const string Token = "hp_secret_token_0123456789";
    private static readonly Uri BaseUrl = new("https://home.example.com/");

    [Fact]
    public async Task Gate_apps_and_tabs_are_read_tolerantly_with_a_bearer_token()
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath switch
        {
            "/portal/api/admin/v1/gate/apps" => Json("""
                { "items": [
                  { "host": "Photos.Example.com", "upstream": "http://immich-server:2283", "mode": "signed-in",
                    "summary": "Everyone signed in", "health": { "status": "up" }, "owner": "homeport", "extra": [1, 2] },
                  { "domain": "https://Sonarr.Example.com/", "target": { "host": "192.168.0.10", "port": 8989 }, "healthy": false,
                    "enabled": false },
                  { "hosts": ["a.example.com", "b.example.com"], "upstream": "10.0.0.5:80", "maintenance": { "enabled": true } },
                  { "host": "c.example.com", "upstream": "http://admin:pw-upstream@backend:8080/app?api_key=q-secret#frag" }
                ], "next": null }
                """),
            "/portal/api/admin/v1/tabs" => Json("""
                [ { "title": "Photos", "url": "https://user:pw-tab@photos.example.com/?access_token=t-secret#x", "category": { "name": "Media" } },
                  { "name": "Local", "url": "/apps/local?token=r-secret" },
                  { "name": "Odd port", "url": "http://wiki.example.com:8443/w/" } ]
                """),
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        });

        var snapshot = await Client(handler).FetchAsync(new Uri("https://home.example.com/portal/"), Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.Problem);
        Assert.Equal("/api/admin/v1/gate/apps", snapshot.GateAppsPath);
        Assert.Equal(
            [
                new GateApp("photos.example.com", "http://immich-server:2283", "signed-in", "Everyone signed in", GateHealth.Healthy),
                new GateApp("sonarr.example.com", "http://192.168.0.10:8989", null, null, GateHealth.Unhealthy, Enabled: false),
                new GateApp("a.example.com", "http://10.0.0.5:80", null, null, GateHealth.Unknown, Maintenance: true),
                new GateApp("b.example.com", "http://10.0.0.5:80", null, null, GateHealth.Unknown, Maintenance: true),
                new GateApp("c.example.com", "http://backend:8080/app", null, null, GateHealth.Unknown),
            ],
            snapshot.GateApps);
        Assert.Equal(
            [
                new Tab("Photos", "https://photos.example.com", "Media"),
                new Tab("Local", "/apps/local", null),
                new Tab("Odd port", "http://wiki.example.com:8443/w/", null),
            ],
            snapshot.Tabs);
        var json = System.Text.Json.JsonSerializer.Serialize(snapshot, Rigging.Contracts.RiggingJson.Options);
        Assert.DoesNotContain("secret", json, StringComparison.Ordinal);
        Assert.DoesNotContain("pw-", json, StringComparison.Ordinal);
        Assert.Equal(2, handler.Requests.Count);
        Assert.All(handler.Requests, r =>
        {
            Assert.Equal(HttpMethod.Get, r.Method);
            Assert.Equal("Bearer", r.Headers.Authorization?.Scheme);
            Assert.Equal(Token, r.Headers.Authorization?.Parameter);
        });
    }

    [Theory]
    [InlineData("""{ "routes": [] }""", "no list")]
    [InlineData("""{ "items": [ { "host": "a.example.com", "upstream": "a:80" }, { "hostname": "no-upstream.example.com" } ] }""", "couldn't read 1 of")]
    [InlineData("""[ { "upstream": "a:80" } ]""", "couldn't read 1 of")]
    [InlineData("""[ "not an object", { "host": "bad host name!", "upstream": "a:80" } ]""", "couldn't read 2 of")]
    [InlineData("""[ { "host": "a.example.com", "upstream": "a:80" }, { "host": "b.example.com", "upstream": "http://backend:70000" } ]""", "couldn't read 1 of")]
    [InlineData("""[ { "host": "a.example.com", "upstream": "not a url at all" } ]""", "couldn't read 1 of")]
    [InlineData("""[ { "host": "a.example.com", "upstream": { "host": "backend", "port": 0 } } ]""", "couldn't read 1 of")]
    public async Task Gate_apps_that_cannot_all_be_read_are_not_shown_at_all(string json, string problem)
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath.EndsWith("/gate/apps", StringComparison.Ordinal)
            ? Json(json)
            : Json("""[ { "name": "No URL" } ]"""));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.GateApps);
        Assert.Null(snapshot.Tabs);
        Assert.Contains(problem, snapshot.Problem, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Tabs: Rigging couldn't read 1 of HomePort's tabs", snapshot.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Tabs_without_a_usable_web_url_are_left_out_without_hiding_the_others()
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath.EndsWith("/gate/apps", StringComparison.Ordinal)
            ? Json("[]")
            : Json("""
                { "result": "success", "data": {
                  "tabs": [
                    { "name": "Photos", "url": "https://photos.example.com/", "url_local": null, "category_id": 2, "enabled": 1 },
                    { "name": "Local only", "url": "", "url_local": "http://192.168.0.10:8096/web?token=lan-secret", "category_id": 9, "enabled": 0 },
                    { "name": "Templated", "url": "https://{domain}/wiki", "category_id": 0 },
                    { "name": "Share", "url": "smb://nas/share" },
                    { "name": "Game", "url": "steam://run/440", "url_local": "" },
                    { "name": "Homepage", "url": "api/v2/page/homepage", "category_id": 0 }
                  ],
                  "categories": [ { "category": "Unsorted", "category_id": 0 }, { "category": "Media", "category_id": 2 } ],
                  "groups": []
                } }
                """));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.Problem);
        Assert.Equal(
            [new Tab("Photos", "https://photos.example.com", "Media"), new Tab("Local only", "http://192.168.0.10:8096/web", null, Enabled: false)],
            snapshot.Tabs);
    }

    [Theory]
    [InlineData("""[ { "name": "Ok", "url": "https://ok.example.com" }, "not an object" ]""")]
    [InlineData("""[ { "name": "Ok", "url": "https://ok.example.com" }, { "url": "https://nameless.example.com" } ]""")]
    [InlineData("""[ { "name": "Ok", "url": "https://ok.example.com" }, { "name": "No URL at all", "url_local": null } ]""")]
    public async Task Structurally_broken_tabs_hide_the_list(string json)
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath.EndsWith("/gate/apps", StringComparison.Ordinal)
            ? Json("[]")
            : Json(json));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.Tabs);
        Assert.Equal("Tabs: Rigging couldn't read 1 of HomePort's tabs (not an object, or no name or URL), so tabs aren't shown.", snapshot.Problem);
    }

    [Fact]
    public async Task Gate_apps_fall_back_to_v2_and_missing_tabs_are_not_available_rather_than_a_problem()
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath == "/api/v2/gate/apps"
            ? Json("[]")
            : new HttpResponseMessage(HttpStatusCode.NotFound));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Empty(snapshot.GateApps!);
        Assert.Equal("/api/v2/gate/apps", snapshot.GateAppsPath);
        Assert.Null(snapshot.Tabs);
        Assert.Null(snapshot.Problem);
        Assert.Equal(
            ["/api/admin/v1/gate/apps", "/api/v2/gate/apps", "/api/admin/v1/tabs"],
            handler.Requests.Select(r => r.RequestUri!.AbsolutePath));
    }

    [Fact]
    public async Task Missing_gate_apps_are_a_problem()
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.GateApps);
        Assert.Null(snapshot.GateAppsPath);
        Assert.Contains("404", snapshot.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_error_on_the_admin_path_is_not_retried_on_v2()
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.Forbidden));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Equal("/api/admin/v1/gate/apps", snapshot.GateAppsPath);
        Assert.DoesNotContain(handler.Requests, r => r.RequestUri!.AbsolutePath == "/api/v2/gate/apps");
    }

    [Fact]
    public async Task A_connection_that_breaks_while_reading_the_answer_is_a_fixed_problem()
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new BreakingStream()) });

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.GateApps);
        Assert.Equal("The connection to HomePort broke while reading its answer.", snapshot.Problem);
        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task A_slow_HomePort_times_out_without_asking_for_tabs()
    {
        var handler = new StubHandler(async (_, ct) =>
        {
            await Task.Delay(Timeout.Infinite, ct);
            return Json("[]");
        });

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.GateApps);
        Assert.Equal("HomePort didn't answer within 0.2 seconds.", snapshot.Problem);
        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task The_callers_cancellation_is_not_a_timeout()
    {
        using var cts = new CancellationTokenSource();
        var handler = new StubHandler(async (_, ct) =>
        {
            await cts.CancelAsync();
            await Task.Delay(Timeout.Infinite, ct);
            return Json("[]");
        });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Client(handler).FetchAsync(BaseUrl, Token, cts.Token));
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, "HTTP 401")]
    [InlineData(HttpStatusCode.Found, "redirect")]
    [InlineData(HttpStatusCode.InternalServerError, "HTTP 500")]
    public async Task Error_answers_become_problems_without_the_token_or_the_body(HttpStatusCode status, string expected)
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(status)
        {
            Content = new StringContent($"bad token {Token}"),
            Headers = { Location = new Uri("https://elsewhere.example.com/") },
        });

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Contains(expected, snapshot.Problem, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, snapshot.Problem, StringComparison.Ordinal);
        Assert.DoesNotContain("bad token", snapshot.Problem, StringComparison.Ordinal);
        Assert.All(handler.Requests, r => Assert.Equal("home.example.com", r.RequestUri!.Host));
    }

    [Fact]
    public async Task Network_errors_and_bad_json_never_echo_messages()
    {
        var failing = new StubHandler(_ => throw new HttpRequestException(HttpRequestError.ConnectionError, $"refused for {Token}"));
        var garbage = new StubHandler(_ => Json($"<html>{Token}</html>"));

        var down = await Client(failing).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);
        var notJson = await Client(garbage).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Equal("Couldn't connect to HomePort.", down.Problem);
        Assert.StartsWith("HomePort's answer wasn't JSON.", notJson.Problem, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, notJson.Problem, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://user:pass@home.example.com/", Token)]
    [InlineData("ftp://home.example.com/", Token)]
    [InlineData("https://home.example.com/", "")]
    [InlineData("https://home.example.com/", "two words")]
    [InlineData("https://home.example.com/", "line\r\nX-Injected: 1")]
    public async Task Bad_settings_are_refused_before_any_request(string url, string token)
    {
        var handler = new StubHandler(_ => Json("[]"));

        var snapshot = await Client(handler).FetchAsync(new Uri(url), token, TestContext.Current.CancellationToken);

        Assert.NotNull(snapshot.Problem);
        Assert.Empty(handler.Requests);
        Assert.False(token.Length > 0 && snapshot.Problem.Contains(token, StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_client_is_registered_for_injection()
    {
        await using var factory = new RiggingFactory();

        var client = factory.Services.GetRequiredService<HomePortClient>();

        Assert.NotNull(client);
    }

    private static HomePortClient Client(StubHandler handler) =>
        new(new HttpClient(handler), TimeProvider.System) { Timeout = TimeSpan.FromMilliseconds(200) };

    private static HttpResponseMessage Json(string json) =>
        new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private sealed class BreakingStream : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => 0; set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) =>
            throw new HttpIOException(HttpRequestError.ResponseEnded, $"ended early for {Token}");

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            throw new HttpIOException(HttpRequestError.ResponseEnded, $"ended early for {Token}");

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class StubHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> respond) : HttpMessageHandler
    {
        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond)
            : this((request, _) => Task.FromResult(respond(request)))
        {
        }

        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return respond(request, cancellationToken);
        }
    }
}
