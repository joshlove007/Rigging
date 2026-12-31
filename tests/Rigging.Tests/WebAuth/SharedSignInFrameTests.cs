using System.Text.RegularExpressions;
using OwnWaters.UI.Theme;
using Rigging.Web.Auth;
using Rigging.Web.Components.Layout;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.WebAuth;

/// <summary>The sign-in pages sit in the shared library's frame, and everything they link to is served.</summary>
public sealed partial class SharedSignInFrameTests(RiggingFactory factory) : IClassFixture<RiggingFactory>
{
    [Theory]
    [InlineData(null, null)]
    [InlineData("dark", "data-theme=\"dark\"")]
    [InlineData("light", "data-theme=\"light\"")]
    [InlineData("\"><script>", null)]
    public async Task The_sign_in_page_is_the_library_frame_in_the_saved_theme(string? cookie, string? attribute)
    {
        using var client = Client(factory, cookies: false);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/signin");
        if (cookie is not null)
        {
            request.Headers.Add("Cookie", "rigging_theme=" + Uri.EscapeDataString(cookie));
        }

        using var response = await client.SendAsync(request, Ct);
        var page = await response.Content.ReadAsStringAsync(Ct);

        var frame = Regex.Match(page, "<div class=\"ow-signin-page\"[^>]*>").Value;
        Assert.Contains("data-ow-theme-cookie=\"rigging_theme\"", frame, StringComparison.Ordinal);
        if (attribute is null)
        {
            Assert.DoesNotContain("data-theme=", frame, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains(attribute, frame, StringComparison.Ordinal);
        }

        Assert.Contains("class=\"ow-signin-card rg-signin\"", page, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"Theme\"", page, StringComparison.Ordinal);
        Assert.Contains("name=\"theme-color\"", page, StringComparison.Ordinal);
        await AssertLinkedFilesAreServedAsync(client, page, "ownwaters.css", "ownwaters-signin.css", "ownwaters-signin.js", "app.css");
    }

    // RiggingTheme builds its own MudTheme from the library's parts, so a part added there has to be taken here.
    [Fact]
    public void Riggings_theme_keeps_the_librarys_popovers_over_the_header() =>
        Assert.Equal(OwnWatersTheme.Theme.ZIndex.Popover, RiggingTheme.Theme.ZIndex.Popover);

    [Fact]
    public async Task The_framed_notice_links_the_library_styles()
    {
        using var client = Client(factory, cookies: false);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/signin");
        request.Headers.Add("Sec-Fetch-Dest", "iframe");

        using var response = await client.SendAsync(request, Ct);
        var page = await response.Content.ReadAsStringAsync(Ct);

        Assert.Contains(FramedSignIn.LinkText, page, StringComparison.Ordinal);
        await AssertLinkedFilesAreServedAsync(client, page, "ownwaters.css", "ownwaters-signin.css", "app.css");
    }

    // Anonymous, since these are what a signed-out browser asks for; the font is the one the stylesheet names.
    private static async Task AssertLinkedFilesAreServedAsync(HttpClient client, string page, params string[] expected)
    {
        var files = Linked().Matches(page).Select(m => m.Groups[1].Value).ToList();
        foreach (var name in expected)
        {
            var stem = Path.GetFileNameWithoutExtension(name);
            var extension = Path.GetExtension(name);
            // Razor pages link the fingerprinted name (app.abc123.css).
            Assert.Contains(files, f => Regex.IsMatch(f, $"(^|/){Regex.Escape(stem)}(\\.[a-z0-9]+)?{Regex.Escape(extension)}$"));
        }

        foreach (var file in files.Append("_content/OwnWaters.UI/fonts/InterVariable.woff2"))
        {
            using var response = await client.GetAsync(new Uri("/" + file.TrimStart('/'), UriKind.Relative), Ct);
            Assert.True(response.IsSuccessStatusCode, $"{file}: {response.StatusCode}");
        }
    }

    [GeneratedRegex("<(?:link rel=\"stylesheet\" href|script src)=\"([^\"]+)\"")]
    private static partial Regex Linked();
}
