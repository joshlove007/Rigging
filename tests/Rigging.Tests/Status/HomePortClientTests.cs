using System.Net;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.HomePort;

namespace Rigging.Tests.Status;

public sealed class HomePortClientTests
{
    private const string Token = "hp_secret_token_0123456789";
    private static readonly Uri BaseUrl = new("https://home.example.com/");

    private const string NoGateApps = """{ "items": [] }""";

    // GET /api/admin/v1/gate/apps as HomePort answers it (GateApiEndpoints.GateAppView), most settings included.
    private const string RealGateApps = """
        { "items": [
          { "id": 7, "host": "photos.example.com", "pathPrefix": null, "tabId": 3, "owner": "rigging", "ownerRef": "compose:immich",
            "upstream": "http://192.168.0.10:2283", "mode": "signed-in", "group": 4, "allowUsers": [], "allowGroups": [],
            "lanNetworks": [], "signInPaths": [], "paths": [], "acceptAnyCertificate": false, "allowLocalBackend": true,
            "preserveHost": false, "passPortalCookies": false, "hostOnlyCookie": true, "framing": "same-origin",
            "extraFrameAncestors": [], "fixHttpRedirects": true, "injectBar": false, "barStyle": "pill", "forwardCookies": "all",
            "cookieAllowList": [], "activityTimeoutSeconds": 1800, "connectTimeoutSeconds": null, "maxRequestBodyMegabytes": null,
            "sameOriginConfirmed": false, "enabled": true, "maintenance": false, "maintenanceMessage": null,
            "whoGetsIn": "Everyone signed in", "health": { "status": "up", "statusCode": 200, "problem": null,
            "checked": "2026-12-22T09:00:00Z", "served": true } },
          { "id": 8, "host": "Sonarr.Example.com", "pathPrefix": null, "owner": "homeport", "ownerRef": null,
            "upstream": "http://192.168.0.10:8989", "mode": "admins", "enabled": false, "maintenance": false,
            "whoGetsIn": "Admins only", "health": { "status": "up", "statusCode": 502, "problem": null,
            "checked": "2026-12-22T09:00:00Z", "served": false } },
          { "id": 9, "host": "home.example.com", "pathPrefix": "/wiki", "owner": "external", "ownerRef": "x-1",
            "upstream": "http://wiki:3000", "mode": "open", "enabled": true, "maintenance": true, "whoGetsIn": "Anyone",
            "health": { "status": "unknown", "statusCode": null, "problem": null, "checked": null, "served": true } },
          { "id": 10, "host": "c.example.com", "owner": "homeport", "upstream": "http://admin:pw-upstream@backend:8080/app?api_key=q-secret#frag",
            "mode": "signed-in", "enabled": true, "maintenance": false, "whoGetsIn": "Everyone signed in",
            "health": { "status": "down", "statusCode": null, "problem": "Connection refused by backend", "checked": "2026-12-22T09:00:00Z", "served": true } }
        ] }
        """;

    [Fact]
    public async Task Gate_apps_are_read_in_HomePorts_shape_with_a_bearer_token()
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath switch
        {
            "/portal/api/admin/v1/gate/apps" => Json(RealGateApps),
            "/portal/api/admin/v1/tabs" => Json("""
                [ { "title": "Photos", "url": "https://user:pw-tab@photos.example.com/?access_token=t-secret#x", "category": { "name": "Media" } },
                  { "name": "Local", "url": "/apps/local?token=r-secret" },
                  { "name": "Odd port", "url": "http://wiki.example.com:8443/w/" } ]
                """),
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        });

        var snapshot = await Client(handler).FetchAsync(new Uri("https://home.example.com/portal/"), Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.Problem);
        Assert.Null(snapshot.ProblemCode);
        Assert.Equal(
            [
                new GateApp("photos.example.com", "http://192.168.0.10:2283", "signed-in", "Everyone signed in", GateHealth.Healthy,
                    Owner: GateOwner.Rigging, OwnerRef: "compose:immich", Id: 7, HealthStatusCode: 200),
                new GateApp("sonarr.example.com", "http://192.168.0.10:8989", "admins", "Admins only", GateHealth.Unhealthy, Enabled: false,
                    Owner: GateOwner.HomePort, Id: 8, HealthStatusCode: 502, Served: false),
                new GateApp("home.example.com", "http://wiki:3000", "open", "Anyone", GateHealth.Unknown, Maintenance: true,
                    Owner: GateOwner.External, OwnerRef: "x-1", Id: 9, PathPrefix: "/wiki"),
                new GateApp("c.example.com", "http://backend:8080/app", "signed-in", "Everyone signed in", GateHealth.Unhealthy,
                    Owner: GateOwner.HomePort, Id: 10),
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
        Assert.DoesNotContain("Connection refused", json, StringComparison.Ordinal);
        Assert.Contains("\"owner\":\"homeport\"", json, StringComparison.Ordinal);
        Assert.Equal(["/portal/api/admin/v1/gate/apps", "/portal/api/admin/v1/tabs"], handler.Requests.Select(r => r.RequestUri!.AbsolutePath));
        Assert.All(handler.Requests, r =>
        {
            Assert.Equal(HttpMethod.Get, r.Method);
            Assert.Equal("Bearer", r.Headers.Authorization?.Scheme);
            Assert.Equal(Token, r.Headers.Authorization?.Parameter);
        });
    }

    [Theory]
    [InlineData("up", "200", true, GateHealth.Healthy)]
    [InlineData("up", "302", true, GateHealth.Healthy)]
    [InlineData("up", "401", true, GateHealth.Healthy)]
    [InlineData("up", "503", true, GateHealth.Unhealthy)]
    [InlineData("down", "null", true, GateHealth.Unhealthy)]
    [InlineData("unknown", "null", false, GateHealth.Unknown)]
    public async Task HomePorts_health_means_any_answer_is_up_so_a_5xx_is_unhealthy(string status, string code, bool served, GateHealth expected)
    {
        var json = $$"""
            { "items": [ { "id": 1, "host": "a.example.com", "upstream": "http://a:80", "mode": "signed-in", "enabled": true,
              "maintenance": false, "owner": "homeport", "whoGetsIn": "Everyone signed in",
              "health": { "status": "{{status}}", "statusCode": {{code}}, "problem": null, "checked": null, "served": {{(served ? "true" : "false")}} } } ] }
            """;
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath.EndsWith("/gate/apps", StringComparison.Ordinal)
            ? Json(json)
            : Problem(404, "not-found"));

        var app = Assert.Single((await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken)).GateApps!);

        Assert.Equal(expected, app.Health);
        Assert.Equal(code == "null" ? null : int.Parse(code, System.Globalization.CultureInfo.InvariantCulture), app.HealthStatusCode);
        Assert.Equal(served, app.Served);
    }

    [Theory]
    [InlineData("""[]""", "no \"items\" list")]
    [InlineData("""{ "apps": [] }""", "no \"items\" list")]
    [InlineData("""{ "items": [ { "host": "a.example.com", "upstream": "http://a:80", "enabled": true }, { "host": "b.example.com", "enabled": true } ] }""", "couldn't read 1 of")]
    [InlineData("""{ "items": [ { "upstream": "http://a:80", "enabled": true } ] }""", "couldn't read 1 of")]
    [InlineData("""{ "items": [ { "host": "a.example.com", "upstream": "http://a:80" } ] }""", "couldn't read 1 of")]
    [InlineData("""{ "items": [ { "host": "a.example.com", "upstream": "http://a:80", "enabled": 1 } ] }""", "couldn't read 1 of")]
    [InlineData("""{ "items": [ "not an object", { "host": "bad host name!", "upstream": "http://a:80", "enabled": true } ] }""", "couldn't read 2 of")]
    [InlineData("""{ "items": [ { "host": "b.example.com", "upstream": "http://backend:70000", "enabled": true } ] }""", "couldn't read 1 of")]
    [InlineData("""{ "items": [ { "host": "a.example.com", "upstream": "not a url at all", "enabled": true } ] }""", "couldn't read 1 of")]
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

    [Theory]
    [InlineData(401, "auth.token-refused", "HomePort refused the token")]
    [InlineData(401, "auth.required", "didn't receive the token")]
    [InlineData(403, "auth.scope", "The token lacks the gate:read scope (HTTP 403)")]
    [InlineData(403, "auth.level", "needs an Admin")]
    [InlineData(403, "owner.not-yours", "isn't Rigging's in HomePort")]
    [InlineData(429, "rate-limited", "rate limit")]
    [InlineData(409, "idempotency.in-progress", "HomePort answered HTTP 409 (idempotency.in-progress).")]
    public async Task Refusals_are_explained_by_HomePorts_problem_code(int status, string code, string expected)
    {
        var handler = new StubHandler(_ => Problem(status, code));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.GateApps);
        Assert.Equal(code, snapshot.ProblemCode);
        Assert.Contains(expected, snapshot.Problem, StringComparison.Ordinal);
        Assert.DoesNotContain("from-homeport", snapshot.Problem, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, snapshot.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_malformed_problem_code_is_ignored()
    {
        var handler = new StubHandler(_ => Problem(403, $"Not a code {Token}"));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.ProblemCode);
        Assert.StartsWith("The token isn't allowed to read this; it needs the gate:read scope (HTTP 403).", snapshot.Problem, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, snapshot.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_tabs_refusal_names_the_read_scope()
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath.EndsWith("/gate/apps", StringComparison.Ordinal)
            ? Json(NoGateApps)
            : Problem(403, "auth.scope"));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Empty(snapshot.GateApps!);
        Assert.Null(snapshot.Tabs);
        Assert.Null(snapshot.ProblemCode);
        Assert.False(snapshot.TabsNotOffered);
        Assert.Equal("Tabs: The token lacks the read scope (HTTP 403). Give Rigging's token read and gate:read.", snapshot.Problem);
    }

    [Fact]
    public async Task Tabs_without_a_usable_web_url_are_left_out_without_hiding_the_others()
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath.EndsWith("/gate/apps", StringComparison.Ordinal)
            ? Json(NoGateApps)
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
            ? Json(NoGateApps)
            : Json(json));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.Tabs);
        Assert.Equal("Tabs: Rigging couldn't read 1 of HomePort's tabs (not an object, or no name or URL), so tabs aren't shown.", snapshot.Problem);
    }

    [Theory]
    [InlineData(401, false, "HomePort didn't accept the token (HTTP 401).")]
    [InlineData(403, false, "The token isn't allowed to read this; it needs the gate:read scope (HTTP 403).")]
    [InlineData(401, true, "HomePort didn't accept the token (HTTP 401).")]
    [InlineData(403, true, "The token isn't allowed to read this; it needs the gate:read scope (HTTP 403).")]
    public async Task A_refusal_whose_problem_body_breaks_or_stalls_keeps_its_status(int status, bool hang, string problem)
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath.EndsWith("/gate/apps", StringComparison.Ordinal)
            ? ProblemBody(status, new BreakingStream("""{ "type": "x", "code": "auth.sc""", hang))
            : Problem(404, "not-found"));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.GateApps);
        Assert.Null(snapshot.ProblemCode);
        Assert.Equal(problem, snapshot.Problem);
        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task A_tabs_404_whose_body_breaks_is_still_not_available()
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath.EndsWith("/gate/apps", StringComparison.Ordinal)
            ? Json(NoGateApps)
            : ProblemBody(404, new BreakingStream("""{ "code": "not-""")));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Empty(snapshot.GateApps!);
        Assert.Null(snapshot.Tabs);
        Assert.True(snapshot.TabsNotOffered);
        Assert.Null(snapshot.Problem);
    }

    [Fact]
    public async Task The_callers_cancellation_while_reading_a_problem_body_still_cancels()
    {
        using var cts = new CancellationTokenSource();
        var handler = new StubHandler(_ =>
        {
            cts.CancelAfter(TimeSpan.FromMilliseconds(50));
            return ProblemBody(401, new BreakingStream("{", hang: true));
        });
        var client = new HomePortClient(new HttpClient(handler), TimeProvider.System) { Timeout = TimeSpan.FromSeconds(30) };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.FetchAsync(BaseUrl, Token, cts.Token));
    }

    [Fact]
    public async Task Missing_tabs_are_not_available_rather_than_a_problem()
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath == "/api/admin/v1/gate/apps"
            ? Json(NoGateApps)
            : Problem(404, "not-found"));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Empty(snapshot.GateApps!);
        Assert.Null(snapshot.Tabs);
        Assert.True(snapshot.TabsNotOffered);
        Assert.Null(snapshot.Problem);
        Assert.Equal(["/api/admin/v1/gate/apps", "/api/admin/v1/tabs"], handler.Requests.Select(r => r.RequestUri!.AbsolutePath));
    }

    [Theory]
    [InlineData(404, true, "HomePort doesn't offer tabs yet")]
    [InlineData(500, false, "HomePort's tabs couldn't be read")]
    [InlineData(403, false, "HomePort's tabs couldn't be read")]
    public async Task Only_a_404_means_HomePort_doesnt_offer_tabs(int status, bool notOffered, string tabText)
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath.EndsWith("/gate/apps", StringComparison.Ordinal)
            ? Json(NoGateApps)
            : Problem(status, status == 404 ? "not-found" : "server-error"));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);
        var tab = Rigging.Web.Status.StatusColumns.Tab(snapshot, ["photos.example.com"]);

        Assert.Null(snapshot.Tabs);
        Assert.Equal(notOffered, snapshot.TabsNotOffered);
        Assert.Equal(notOffered, snapshot.Problem is null);
        Assert.Equal(Rigging.Web.Status.TabState.Unknown, tab.State);
        Assert.Equal(tabText, tab.Text);
    }

    [Fact]
    public async Task Tabs_are_not_called_unoffered_when_HomePort_cant_be_reached()
    {
        var handler = new StubHandler(_ => throw new HttpRequestException(HttpRequestError.ConnectionError, "refused"));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.Tabs);
        Assert.False(snapshot.TabsNotOffered);
    }

    [Fact]
    public async Task Missing_gate_apps_are_a_problem_and_there_is_no_fallback_path()
    {
        var handler = new StubHandler(_ => Problem(404, "not-found"));

        var snapshot = await Client(handler).FetchAsync(BaseUrl, Token, TestContext.Current.CancellationToken);

        Assert.Null(snapshot.GateApps);
        Assert.Contains("HTTP 404", snapshot.Problem, StringComparison.Ordinal);
        Assert.DoesNotContain(handler.Requests, r => r.RequestUri!.AbsolutePath.Contains("/v2/", StringComparison.Ordinal));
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

    private static HttpResponseMessage ProblemBody(int status, Stream body)
    {
        var content = new StreamContent(body);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/problem+json");
        return new HttpResponseMessage((HttpStatusCode)status) { Content = content };
    }

    private static HttpResponseMessage Json(string json) =>
        new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    /// <summary>An RFC 9457 answer as HomePort sends it; the title carries a marker that must never be repeated.</summary>
    private static HttpResponseMessage Problem(int status, string code) => new((HttpStatusCode)status)
    {
        Content = new StringContent(
            System.Text.Json.JsonSerializer.Serialize(new
            {
                type = "https://github.com/joshlove007/HomePort/blob/main/docs/admin-api.md#errors",
                title = "Refused, said from-homeport",
                status,
                code,
                traceId = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            }),
            Encoding.UTF8,
            "application/problem+json"),
    };

    /// <summary>
    /// A body that sends <paramref name="prefix"/>, then fails as a cut-off HTTP body does (<see cref="HttpIOException"/>)
    /// or, with <paramref name="hang"/>, waits until it's cancelled.
    /// </summary>
    private sealed class BreakingStream(string prefix = "", bool hang = false) : Stream
    {
        private readonly byte[] start = Encoding.UTF8.GetBytes(prefix);
        private int sent;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => 0; set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) =>
            throw new HttpIOException(HttpRequestError.ResponseEnded, $"ended early for {Token}");

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (sent < start.Length)
            {
                var n = Math.Min(buffer.Length, start.Length - sent);
                start.AsMemory(sent, n).CopyTo(buffer);
                sent += n;
                return n;
            }

            if (hang)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            throw new HttpIOException(HttpRequestError.ResponseEnded, $"ended early for {Token}");
        }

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
