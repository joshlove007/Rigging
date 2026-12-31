using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Agent.Jobs;
using Rigging.Agent.Library;
using Rigging.Contracts;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Tests.Secrets;
using Rigging.Web.Auth;
using Rigging.Web.Connections;
using Rigging.Web.Library;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Library;

/// <summary>SHIP Directory, and SHIP's link to install it (OwnWaters contract C28).</summary>
public sealed class DirectoryInstallTests
{
    private const string Realm = "home.example.test";
    private const string Person = "ann.example";

    private static readonly DirectoryRecipe Released = new("joshlove007/ship-directory:1.6.0@sha256:" + new string('a', 64));

    [Theory]
    [InlineData("home.example.test")]
    [InlineData("ad.example.com")]
    [InlineData("home.lan")]
    [InlineData("a-1.b2")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.test")] // 44
    public void A_directory_name_can_be(string realm) => Assert.True(DirectoryRecipe.IsRealm(realm));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("home")]
    [InlineData("Home.example.test")]
    [InlineData("home.example.test.")]
    [InlineData(".home.test")]
    [InlineData("home..test")]
    [InlineData("-home.test")]
    [InlineData("home-.test")]
    [InlineData("ho_me.test")]
    [InlineData("192.168.1.10")]
    [InlineData("dc1.example.com")]
    [InlineData("d-c1.example.com")]
    [InlineData("builtin.example.com")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.test")] // 45
    [InlineData("home.test\n")]
    [InlineData("home.test\n      SD_X: 1")]
    [InlineData("home.test\"")]
    [InlineData("home.test ")]
    [InlineData("${HOME}.test")]
    [InlineData("$$.test")]
    [InlineData("hоme.test")] // a Cyrillic o
    public void A_directory_name_cant_be(string? realm) => Assert.False(DirectoryRecipe.IsRealm(realm));

    [Theory]
    [InlineData("a")]
    [InlineData("ann.example")]
    [InlineData("on")]
    [InlineData("null")]
    [InlineData("a-b_c.d9")]
    [InlineData("abcdefghijklmnopqrst")]
    public void A_first_user_can_be(string name) => Assert.True(DirectoryRecipe.IsFirstUser(name));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Ann")]
    [InlineData("1ann")]
    [InlineData("ann.")]
    [InlineData("ann example")]
    [InlineData("ann\n")]
    [InlineData("ann\"")]
    [InlineData("${X}")]
    [InlineData("a;rm")]
    [InlineData("abcdefghijklmnopqrstu")]
    [InlineData("administrator")]
    [InlineData("krbtgt")]
    [InlineData("users")]
    [InlineData("svc-ship")]
    public void A_first_user_cant_be(string? name) => Assert.False(DirectoryRecipe.IsFirstUser(name));

    [Fact]
    public void The_compose_file_is_SHIP_Directorys_apps_profile_with_the_values_quoted()
    {
        var compose = Released.Compose(Realm, "on", 3890, 636);

        var (document, problem) = ComposeYaml.ToDocument(compose);
        Assert.Null(problem);
        using var read = JsonDocument.Parse(document!);
        var service = Assert.Single(read.RootElement.GetProperty("services").EnumerateObject()).Value;
        Assert.Equal(Released.Image, service.GetProperty("image").GetString());
        Assert.Equal(Realm, service.GetProperty("environment").GetProperty("SD_REALM").GetString());
        Assert.Equal("on", service.GetProperty("environment").GetProperty("SD_FIRST_USER").GetString());
        Assert.Equal(["3890:389", "636:636"], service.GetProperty("ports").EnumerateArray().Select(p => p.GetString()));
        Assert.Equal("data:/data", Assert.Single(service.GetProperty("volumes").EnumerateArray()).GetString());
        Assert.Equal("ship-directory", service.GetProperty("container_name").GetString());

        Assert.Equal((3890, 636), Released.Read(DirectoryRecipe.Project, compose));
        Assert.DoesNotContain("privileged", compose, StringComparison.Ordinal);
    }

    [Fact]
    public void Plain_LDAP_is_published_only_when_asked_for()
    {
        var compose = Released.Compose(Realm, Person, null, 636);

        Assert.DoesNotContain("389", compose, StringComparison.Ordinal);
        var (document, problem) = ComposeYaml.ToDocument(compose);
        Assert.Null(problem);
        using var read = JsonDocument.Parse(document!);
        var service = Assert.Single(read.RootElement.GetProperty("services").EnumerateObject()).Value;
        Assert.Equal(["636:636"], service.GetProperty("ports").EnumerateArray().Select(p => p.GetString()));
        Assert.Equal(((int?)null, 636), Released.Read(DirectoryRecipe.Project, compose));
        Assert.Null(DirectoryRecipe.Conflict([FakeDocker.Container("ldap", "example/ldap", ports: [new("0.0.0.0", 389, 389, "tcp")])], null, 636));
    }

    [Fact]
    public void The_choices_kept_for_one_return_are_for_that_session_only()
    {
        var drafts = new DirectoryDrafts(TimeProvider.System);
        drafts.Save("one", new("h1", true, 389, 636));

        Assert.Null(drafts.Take("two"));
        Assert.Null(drafts.Take(null));
        Assert.Equal(new DirectoryDraft("h1", true, 389, 636), drafts.Take("one"));
        Assert.Null(drafts.Take("one"));
    }

    [Fact]
    public void Only_exactly_that_file_is_deployed()
    {
        var compose = Released.Compose(Realm, Person, 389, 636);

        Assert.Null(Released.Read("other", compose));
        Assert.Null(Released.Read(DirectoryRecipe.Project, compose + "    privileged: true\n"));
        Assert.Null(Released.Read(DirectoryRecipe.Project, compose.Replace(Realm, "dc1.example.com", StringComparison.Ordinal)));
        Assert.Null(Released.Read(DirectoryRecipe.Project, compose.Replace(Person, "Administrator", StringComparison.Ordinal)));
        Assert.Null(Released.Read(DirectoryRecipe.Project, compose.Replace("\"389:389\"", "\"636:389\"", StringComparison.Ordinal)));
        Assert.Null(Released.Read(DirectoryRecipe.Project, compose.Replace("\"389:389\"", "\"0389:389\"", StringComparison.Ordinal)));
        Assert.Null(Released.Read(DirectoryRecipe.Project, compose.Replace("\"389:389\"", "\"99999:389\"", StringComparison.Ordinal)));
        Assert.Null(Released.Read(DirectoryRecipe.Project, compose.Replace("1.6.0@sha256:aaaa", "1.6.0@sha256:bbbb", StringComparison.Ordinal)));
        Assert.Throws<ArgumentException>(() => Released.Compose("x\ny.test", Person, 389, 636));
        Assert.Throws<ArgumentException>(() => Released.Compose(Realm, "a\"b", 389, 636));
    }

    [Fact]
    public void Without_a_published_image_nothing_is_deployed()
    {
        var current = DirectoryRecipe.Current;
        if (current.Image is { } image)
        {
            Assert.Matches(@"^[^\s@]+:[^\s@:/]+@sha256:[0-9a-f]{64}$", image);
            return;
        }

        Assert.Null(current.Read(DirectoryRecipe.Project, DirectoryRecipe.Preview(null, Realm, Person, 389, 636)));
        Assert.Throws<InvalidOperationException>(() => current.Compose(Realm, Person, 389, 636));
    }

    [Fact]
    public void Ports_a_container_holds_are_stepped_around()
    {
        InventorySnapshot Snapshot(params ContainerInfo[] containers) => new(DateTimeOffset.UnixEpoch, containers);
        ContainerInfo On(string name, params int[] ports) =>
            FakeDocker.Container(name, "example/app", ports: [.. ports.Select(p => new PortBinding("0.0.0.0", p, p, "tcp"))]);

        Assert.Equal((389, 636), DirectoryRecipe.FreePorts(null));
        Assert.Equal((3890, 636), DirectoryRecipe.FreePorts(Snapshot(On("ldap", 389))));
        Assert.Equal((3891, 6360), DirectoryRecipe.FreePorts(Snapshot(On("ldap", 389, 3890, 636))));

        Assert.Null(DirectoryRecipe.Conflict([On("web", 80)], 389, 636));
        Assert.Contains("Port 636", DirectoryRecipe.Conflict([On("web", 636)], 389, 636), StringComparison.Ordinal);
        Assert.Contains("called ship-directory", DirectoryRecipe.Conflict([On(DirectoryRecipe.Project)], 389, 636), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://ship.example.com/setup?step=2#top", "https://ship.example.com/setup?step=2#top")]
    [InlineData("https://SHIP.example.com:443/setup", "https://ship.example.com/setup")]
    [InlineData("https://ship.example.com", "https://ship.example.com/")]
    [InlineData("https://ship.example.com//evil.example", "https://ship.example.com//evil.example")]
    [InlineData("https://ship.example.com/?next=https://evil.example", "https://ship.example.com/?next=https://evil.example")]
    public void The_way_back_to_SHIP_is_kept(string url, string expected) =>
        Assert.Equal(expected, ShipReturn.Match(url, [null, "https://ship.example.com"]));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("/setup")]
    [InlineData("//ship.example.com/setup")]
    [InlineData("http://ship.example.com/setup")]
    [InlineData("https://ship.example.com:8443/setup")]
    [InlineData("https://ship.example.com.evil.example/setup")]
    [InlineData("https://evil.example/https://ship.example.com")]
    [InlineData("https://ship.example.com@evil.example/")]
    [InlineData("https://someone@ship.example.com/")]
    [InlineData("https://evil.example\\@ship.example.com/")]
    [InlineData("https://ship.example.com\\@evil.example/")]
    [InlineData("https:/ship.example.com/")]
    [InlineData("javascript://ship.example.com/%0Aalert(1)")]
    [InlineData("https://ship.example.com/a b")]
    [InlineData("https://ship.example.com/\r\n")]
    [InlineData("https://shіp.example.com/")] // a Cyrillic i
    public void Anywhere_else_is_ignored(string? url) => Assert.Null(ShipReturn.Match(url, ["https://ship.example.com"]));

    [Fact]
    public void Without_a_saved_address_or_past_the_length_there_is_no_way_back()
    {
        Assert.Null(ShipReturn.Match("https://ship.example.com/", []));
        Assert.Null(ShipReturn.Match("https://ship.example.com/" + new string('a', ShipReturn.MaxLength), ["https://ship.example.com"]));
        Assert.Null(ShipReturn.Match("https://ship.example.com/" + new string('<', 400), ["https://ship.example.com"]));
    }

    [Fact]
    public async Task The_link_keeps_its_parameters_through_sign_in_and_only_prefills()
    {
        const string link = "/library/install/ship-directory?realm=home.example.test&firstUser=ann.example"
            + "&returnUrl=https%3A%2F%2Fship.example.com%2Fsetup%3Fstep%3D2";
        await using var factory = new RiggingFactory();
        using var app = factory.WithWebHostBuilder(b => b
            .UseSetting("Rigging:SignIn:Providers:ship:Preset", "ship")
            .UseSetting("Rigging:SignIn:Providers:ship:Issuer", "https://ship.example.com"));
        var (_, secret) = await CreateAdminAsync(app, "linked");
        using var client = app.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });

        using var asked = await client.GetAsync(new Uri(link, UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.Redirect, asked.StatusCode);
        var signIn = asked.Headers.Location!.OriginalString;
        Assert.Equal(SignInPaths.SignInFor(link), signIn);

        using var password = await PostFormAsync(client, signIn, "signin", new() { ["UserName"] = "linked", ["Password"] = Password });
        using var code = await PostFormAsync(client, SignInPaths.Code, "signin-code", new() { ["Code"] = CodeNow(secret) });
        Assert.Equal(link, code.Headers.Location?.OriginalString);

        var page = await client.GetStringAsync(new Uri(link, UriKind.Relative), Ct);
        Assert.Contains("Install SHIP Directory", page, StringComparison.Ordinal);
        Assert.Contains("href=\"https://ship.example.com/setup?step=2\"", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Rigging can't use", page, StringComparison.Ordinal);

        var elsewhere = await client.GetStringAsync(new Uri(
            "/library/install/ship-directory?realm=Bad%22Name&returnUrl=https%3A%2F%2Fevil.example%2Fx", UriKind.Relative), Ct);
        Assert.Contains("Rigging can't use", WebUtility.HtmlDecode(elsewhere), StringComparison.Ordinal);
        Assert.DoesNotContain("evil.example", Regex.Replace(elsewhere, "<!--.*?-->", "", RegexOptions.Singleline), StringComparison.Ordinal);
        Assert.DoesNotContain("Back to SHIP", elsewhere, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Installing_needs_the_second_factor_and_is_audited()
    {
        await using var h = await EngineHarness.StartAsync(s => s.AddSingleton(Released));
        await ConnectArcaneAsync(h);
        h.Docker.Containers = () => h.Arcane.Requests.Any(r => r.Line.EndsWith("action=up", StringComparison.Ordinal))
            ? [FakeDocker.Container(DirectoryRecipe.Project, "joshlove007/ship-directory", DirectoryRecipe.Project)]
            : [];
        var library = h.Get<LibraryService>();
        var (session, code) = await RecoveryKeyFlowTests.SessionAsync(h);
        var asked = h.Arcane.Requests.Count;

        var unconfirmed = await library.InstallDirectoryAsync(h.HostId, Realm, Person, 389, 636, EngineHarness.Admin, session, null, h.Ct);
        Assert.Equal(LibraryStates.Refused, unconfirmed.State);
        Assert.Equal(asked, h.Arcane.Requests.Count);

        Assert.True(await h.Get<StepUp>().ConfirmCodeAsync(session, code, EngineHarness.Admin.Address, h.Ct));
        var injected = await library.InstallDirectoryAsync(
            h.HostId, "home.test\"\n", Person, 389, 636, EngineHarness.Admin, session, null, h.Ct);
        Assert.Equal(LibraryStates.Refused, injected.State);
        Assert.Equal(asked, h.Arcane.Requests.Count);

        var installed = await library.InstallDirectoryAsync(h.HostId, Realm, Person, null, 636, EngineHarness.Admin, session, null, h.Ct);
        Assert.Equal(LibraryStates.Running, installed.State);
        var created = h.Arcane.Requests.First(r => r.Body.Contains("composeContent", StringComparison.Ordinal)).Body;
        var sent = JsonElement.Parse(Regex.Match(created, @"\{""name"".*\}").Value);
        Assert.Equal(Released.Compose(Realm, Person, null, 636), sent.GetProperty("composeContent").GetString());
        var env = sent.GetProperty("envContent").GetString()!;
        Assert.Matches("RIGGING_VOLUME_SUFFIX='[0-9a-f]{6}'", env);
        Assert.Matches("RIGGING_NETWORK_SUFFIX='[0-9a-f]{6}'", env);

        var audited = await AgentTestHost.WithDbAsync(h.App, db => db.Audit.Select(a => a.Action + " " + a.Details).ToListAsync(h.Ct));
        Assert.Contains(audited, a => a.StartsWith($"library.install ship-directory for {Realm}, first user {Person}", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Without_a_published_image_the_server_refuses()
    {
        await using var h = await EngineHarness.StartAsync(s => s.AddSingleton(new DirectoryRecipe((string?)null)));
        await ConnectArcaneAsync(h);
        var (session, code) = await RecoveryKeyFlowTests.SessionAsync(h);
        Assert.True(await h.Get<StepUp>().ConfirmCodeAsync(session, code, EngineHarness.Admin.Address, h.Ct));
        var asked = h.Arcane.Requests.Count;

        var result = await h.Get<LibraryService>().InstallDirectoryAsync(
            h.HostId, Realm, Person, 389, 636, EngineHarness.Admin, session, null, h.Ct);

        Assert.Equal(LibraryStates.Refused, result.State);
        Assert.Contains("isn't released", result.Message, StringComparison.Ordinal);
        Assert.Equal(asked, h.Arcane.Requests.Count);
    }

    [Fact]
    public async Task A_taken_port_is_said_before_and_after_the_deploy()
    {
        var arcane = new FakeArcane();
        using var log = new StringWriter();
        using var jobs = new AgentJobs(TextWriter.Synchronized(log), TimeProvider.System);
        List<ContainerInfo> running = [FakeDocker.Container("old-ldap", "example/ldap", "old", [new("0.0.0.0", 389, 389, "tcp")])];
        var docker = new FakeDocker { Containers = () => running };
        using var installer = new LibraryInstaller(() => new ArcaneSettings("http://arcane.test:3552", null, ApiKey: arcane.ApiKey),
            () => docker, arcane, jobs, TextWriter.Synchronized(log)) { VerifyDelay = TimeSpan.Zero, DirectoryApp = Released };
        var compose = Released.Compose(Realm, Person, 389, 636);

        async Task<LibraryDeployResult> RunAsync()
        {
            var started = installer.Request(new(DirectoryRecipe.Project, compose, LibraryRules.Hash(compose)))!;
            await jobs.WaitAsync(started.Code!, TimeSpan.FromSeconds(10), Ct);
            return installer.Request(new(Code: started.Code))!;
        }

        var held = await RunAsync();
        Assert.Equal(LibraryStates.Failed, held.State);
        Assert.Contains("old-ldap", held.Message, StringComparison.Ordinal);
        Assert.Empty(arcane.Requests);

        running.Clear();
        arcane.Stream = """{"error":"Bind for 0.0.0.0:389 failed: port is already allocated"}""" + "\n";
        var outside = await RunAsync();
        Assert.Equal(LibraryStates.Failed, outside.State);
        Assert.Contains("Port 389 or 636 is already in use", outside.Message, StringComparison.Ordinal);

        // The same file is refused by an agent with no published image, or another one.
        using var older = new LibraryInstaller(() => new ArcaneSettings("http://arcane.test:3552", null, ApiKey: arcane.ApiKey),
            () => docker, arcane, jobs, TextWriter.Synchronized(log));
        if (DirectoryRecipe.Current.Image is null)
        {
            Assert.Null(older.Request(new(DirectoryRecipe.Project, compose, LibraryRules.Hash(compose))));
        }
    }

    private static async Task ConnectArcaneAsync(EngineHarness h)
    {
        var saved = await h.Get<ConnectionsService>().SaveArcaneAsync(
            h.HostId, new("http://arcane.test:3552"), h.Arcane.ApiKey, clearKey: false, EngineHarness.Admin, h.Ct);
        Assert.True(saved.Ok, saved.Message);
    }
}
