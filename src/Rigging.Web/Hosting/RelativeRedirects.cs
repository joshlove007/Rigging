namespace Rigging.Web.Hosting;

/// <summary>
/// Blazor's server-side redirects (NavigationManager.NavigateTo) are absolute URLs built from the request's own host and
/// port, which behind a proxy aren't the address the browser used (design §8, the Cosmos port bug). This turns a
/// redirect to the request's own origin into a relative one, which the browser resolves against the address it's on.
/// A relative redirect never starts with <c>//</c> or <c>/\</c>, which a browser would read as another site.
/// </summary>
internal static class RelativeRedirects
{
    public static IApplicationBuilder UseRelativeRedirects(this IApplicationBuilder app) => app.Use((context, next) =>
    {
        context.Response.OnStarting(() =>
        {
            if (Rewrite(context.Request, context.Response.Headers.Location.ToString()) is { } location)
            {
                context.Response.Headers.Location = location;
            }

            return Task.CompletedTask;
        });
        return next(context);
    });

    /// <summary>The Location to send instead of <paramref name="location"/>, or null to leave it as it is.</summary>
    internal static string? Rewrite(HttpRequest request, string location)
    {
        if (location.StartsWith("//", StringComparison.Ordinal) || location.StartsWith("/\\", StringComparison.Ordinal))
        {
            return SingleLeadingSlash(location);
        }

        return location.StartsWith('/') ||
               !Uri.TryCreate(location, UriKind.Absolute, out var target) ||
               !Uri.TryCreate($"{request.Scheme}://{request.Host}", UriKind.Absolute, out var self) ||
               !string.Equals(target.Scheme, self.Scheme, StringComparison.OrdinalIgnoreCase) ||
               !string.Equals(target.Authority, self.Authority, StringComparison.OrdinalIgnoreCase)
            ? null
            : SingleLeadingSlash(target.PathAndQuery + target.Fragment);
    }

    private static string SingleLeadingSlash(string path) => "/" + path.TrimStart('/', '\\');
}
