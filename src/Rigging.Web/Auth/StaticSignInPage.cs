namespace Rigging.Web.Auth;

/// <summary>The sign-in pages written as strings, outside Razor: one card in the shared library's sign-in frame.</summary>
internal static class StaticSignInPage
{
    /// <summary>The whole page. Every argument is trusted HTML: encode any value from a request first.</summary>
    /// <param name="title">The page's title.</param>
    /// <param name="card">What's in the card.</param>
    /// <param name="head">Extra head tags, such as a meta refresh.</param>
    public static string Html(string title, string card, string head = "") =>
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\" />" + head +
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" /><meta name=\"color-scheme\" content=\"light dark\" />" +
        $"<title>{title}</title>" +
        "<link rel=\"stylesheet\" href=\"/_content/OwnWaters.UI/ownwaters.css\" />" +
        "<link rel=\"stylesheet\" href=\"/_content/OwnWaters.UI/ownwaters-signin.css\" />" +
        "<link rel=\"stylesheet\" href=\"/app.css\" /></head><body>" +
        "<div class=\"ow-signin-page\"><main class=\"ow-signin-main\"><section class=\"ow-signin-card rg-signin\">" +
        card +
        "</section></main></div></body></html>";
}
