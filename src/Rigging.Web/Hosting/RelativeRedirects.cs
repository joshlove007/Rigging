namespace Rigging.Web.Hosting;

/// <summary>
/// Blazor's server-side redirects (NavigationManager.NavigateTo) are absolute URLs built from the request's own host and
/// port, which behind a proxy aren't the address the browser used (design §8, the Cosmos port bug). This turns a
/// redirect to the request's own origin into a relative one, which the browser resolves against the address it's on.
/// </summary>
internal static class RelativeRedirects
{
    public static IApplicationBuilder UseRelativeRedirects(this IApplicationBuilder app) => app.Use((context, next) =>
    {
        context.Response.OnStarting(() =>
        {
            var response = context.Response;
            if (response.Headers.Location.ToString() is { Length: > 0 } location &&
                Uri.TryCreate(location, UriKind.Absolute, out var target) &&
                Uri.TryCreate($"{context.Request.Scheme}://{context.Request.Host}", UriKind.Absolute, out var self) &&
                string.Equals(target.Scheme, self.Scheme, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(target.Authority, self.Authority, StringComparison.OrdinalIgnoreCase))
            {
                response.Headers.Location = target.PathAndQuery + target.Fragment;
            }

            return Task.CompletedTask;
        });
        return next(context);
    });
}
