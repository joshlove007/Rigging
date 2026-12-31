using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Rigging.Agent.Inventory;
using Rigging.Contracts;

namespace Rigging.Tests.AgentInventory;

/// <summary>Sign-ins for private registries: used where the registry asks, and nowhere but that registry.</summary>
public sealed class RegistrySignInTests
{
    private static readonly string Old = "sha256:" + new string('a', 64);
    private static readonly string New = "sha256:" + new string('b', 64);
    private static readonly RegistryLogin Login = new("deploy", "example pass word");

    private static string Basic => "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Login.User}:{Login.Password}"));

    [Fact]
    public async Task A_private_image_is_read_with_a_token_the_saved_sign_in_got()
    {
        var registry = new PrivateRegistry();
        using var checker = new RegistryChecker(registry, TimeProvider.System, host => host == "example.com" ? Login : null);

        var report = await checker.CheckAsync([new ImageInfo("example.com/team/app:1", Old)], force: false, Ct);

        Assert.Equal(ImageUpdateStates.Available, Assert.Single(report.Images).State);
        // The password goes to the token address only, after the registry asked.
        Assert.Equal([null, Basic, "Bearer pull-token"], registry.Requests.Select(r => r.Authorization));
        Assert.Equal("/token", registry.Requests[1].Url.AbsolutePath);
    }

    [Fact]
    public async Task A_sign_in_is_only_used_for_its_own_registrys_images()
    {
        var registry = new PrivateRegistry();
        using var checker = new RegistryChecker(registry, TimeProvider.System, host => host == "example.com" ? Login : null);

        var report = await checker.CheckAsync([new ImageInfo("other.example.com/team/app:1", Old)], force: false, Ct);

        Assert.Equal(ImageUpdateStates.SignIn, Assert.Single(report.Images).State);
        Assert.Contains("Add it under Settings", report.Images[0].Message, StringComparison.Ordinal);
        Assert.DoesNotContain(registry.Requests, r => r.Authorization?.StartsWith("Basic", StringComparison.Ordinal) == true);
    }

    [Theory]
    [InlineData("https://evil.example.net/token")]
    [InlineData("https://example.com.example.net/token")]
    [InlineData("https://auth.docker.io/token")]
    public async Task A_registry_that_points_at_another_host_does_not_get_the_password_sent_there(string realm)
    {
        var registry = new PrivateRegistry { Realm = realm };
        using var checker = new RegistryChecker(registry, TimeProvider.System, _ => Login);

        var report = await checker.CheckAsync([new ImageInfo("example.com/team/app:1", Old)], force: false, Ct);

        var image = Assert.Single(report.Images);
        Assert.Equal(ImageUpdateStates.SignIn, image.State);
        Assert.Contains("didn't send the password", image.Message, StringComparison.Ordinal);
        Assert.All(registry.Requests, r => Assert.DoesNotContain("Basic", r.Authorization ?? "", StringComparison.Ordinal));
        Assert.False((await checker.SignInAsync("example.com", Login, Ct)).Ok);
        Assert.All(registry.Requests, r => Assert.DoesNotContain("Basic", r.Authorization ?? "", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("registry-1.docker.io", "https://auth.docker.io/token", true)]
    [InlineData("registry.gitlab.com", "https://gitlab.com/jwt/auth", true)]
    [InlineData("ghcr.io", "https://ghcr.io/token", true)]
    [InlineData("registry.example.com:5000", "https://registry.example.com:5001/auth", true)]
    [InlineData("ghcr.io", "https://gitlab.com/jwt/auth", false)]
    [InlineData("registry-1.docker.io", "https://auth.docker.io:8443/token", false)]
    [InlineData("registry.example.com", "http://registry.example.com/token", false)]
    [InlineData("registry.example.com", "https://auth.example.com/token", false)]
    public void Where_a_password_may_go(string registry, string realm, bool allowed) =>
        Assert.Equal(allowed, RegistryChecker.MaySignInAt(registry, new Uri(realm)));

    [Fact]
    public async Task A_refused_password_is_tried_once_a_run_and_public_images_still_work()
    {
        var registry = new PrivateRegistry { PublicRepository = "team/public" };
        using var checker = new RegistryChecker(registry, TimeProvider.System, _ => Login with { Password = "wrong" });

        var report = await checker.CheckAsync(
            [new ImageInfo("example.com/team/app:1", Old), new ImageInfo("example.com/team/other:1", Old), new ImageInfo("example.com/team/public:1", Old)],
            force: false, Ct);

        Assert.Equal([ImageUpdateStates.SignIn, ImageUpdateStates.SignIn, ImageUpdateStates.Available], report.Images.Select(i => i.State));
        Assert.All(report.Images.Take(2), i => Assert.Contains("didn't accept the saved sign-in", i.Message, StringComparison.Ordinal));
        Assert.Single(registry.Requests, r => r.Authorization?.StartsWith("Basic", StringComparison.Ordinal) == true);
    }

    [Fact]
    public async Task A_registry_with_plain_sign_in_gets_it_on_the_request()
    {
        var registry = new PrivateRegistry { PlainSignIn = true };
        using var checker = new RegistryChecker(registry, TimeProvider.System, _ => Login);

        var report = await checker.CheckAsync([new ImageInfo("example.com/team/app:1", Old)], force: false, Ct);

        Assert.Equal(ImageUpdateStates.Available, Assert.Single(report.Images).State);
        Assert.Equal([null, Basic], registry.Requests.Select(r => r.Authorization));
    }

    [Fact]
    public async Task A_sign_in_saved_after_a_check_counts_on_the_next_one()
    {
        var registry = new PrivateRegistry();
        RegistryLogin? saved = null;
        using var checker = new RegistryChecker(registry, TimeProvider.System, _ => saved);
        ImageInfo[] images = [new("example.com/team/app:1", Old)];

        Assert.Equal(ImageUpdateStates.SignIn, (await checker.CheckAsync(images, force: false, Ct)).Images[0].State);
        saved = Login;

        Assert.Equal(ImageUpdateStates.Available, (await checker.CheckAsync(images, force: false, Ct)).Images[0].State);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_test_button_signs_in_without_reading_an_image(bool plain)
    {
        var registry = new PrivateRegistry { PlainSignIn = plain };
        using var checker = new RegistryChecker(registry, TimeProvider.System);

        Assert.Equal((true, "Signed in to example.com."), await checker.SignInAsync("example.com", Login, Ct));
        var (ok, message) = await checker.SignInAsync("example.com", Login with { Password = "wrong" }, Ct);

        Assert.False(ok);
        Assert.Equal("example.com didn't accept that user name and password.", message);
        Assert.All(registry.Requests, r => Assert.DoesNotContain("manifests", r.Url.AbsolutePath, StringComparison.Ordinal));
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed record Seen(Uri Url, string? Authorization);

    // A registry whose images are private: a token needs the sign-in, or (PlainSignIn) every request does.
    private sealed class PrivateRegistry : HttpMessageHandler
    {
        public string Realm { get; set; } = "https://example.com/token";
        public bool PlainSignIn { get; set; }
        public string? PublicRepository { get; set; }
        public List<Seen> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var authorization = request.Headers.Authorization?.ToString();
            var url = request.RequestUri!;
            Requests.Add(new(url, authorization));
            if (url.AbsolutePath == "/token")
            {
                var open = PublicRepository is { } name && Uri.UnescapeDataString(url.Query).Contains(name, StringComparison.Ordinal);
                if (authorization == Basic)
                {
                    return Token("pull-token");
                }

                return authorization is null ? Token(open ? "pull-token" : "anonymous")
                    : Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
            }

            if (authorization != (PlainSignIn ? Basic : "Bearer pull-token"))
            {
                var refused = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                refused.Headers.WwwAuthenticate.Add(PlainSignIn
                    ? new AuthenticationHeaderValue("Basic", "realm=\"registry\"")
                    : new AuthenticationHeaderValue("Bearer", $"realm=\"{Realm}\",service=\"registry\""));
                return Task.FromResult(refused);
            }

            var answer = new HttpResponseMessage(HttpStatusCode.OK);
            answer.Headers.TryAddWithoutValidation("Docker-Content-Digest", New);
            return Task.FromResult(answer);
        }

        private static Task<HttpResponseMessage> Token(string token) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent($$"""{"token":"{{token}}"}""", Encoding.UTF8, "application/json"),
        });
    }
}
