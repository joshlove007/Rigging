namespace Rigging.Web;

/// <summary>
/// The image has no shell or curl, so Docker's HEALTHCHECK runs the app itself with <c>--healthcheck [url]</c>, which
/// asks the running instance for <c>/healthz</c> and exits 0 when it answers. Without a URL it works out the local
/// address from ASPNETCORE_URLS, then ASPNETCORE_HTTP_PORTS, then 8080.
/// </summary>
internal static class HealthCheck
{
    public static async Task<int> RunAsync(string[] args)
    {
        var index = Array.IndexOf(args, "--healthcheck");
        var url = index >= 0 && index + 1 < args.Length ? args[index + 1] : LocalUrl();
        if (url is null)
        {
            await Console.Error.WriteLineAsync(
                "ASPNETCORE_URLS has no http:// address to probe. Override the HEALTHCHECK with --healthcheck <url>.");
            return 1;
        }

        // Never through HTTP_PROXY: Docker passes proxy settings into containers, and the proxy can't reach loopback.
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(5) };
        try
        {
            using var response = await http.GetAsync(new Uri(url));
            return response.IsSuccessStatusCode ? 0 : 1;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException)
        {
            return 1;
        }
    }

    internal static string? LocalUrl() => LocalUrl(
        Environment.GetEnvironmentVariable("ASPNETCORE_URLS"),
        Environment.GetEnvironmentVariable("ASPNETCORE_HTTP_PORTS"));

    /// <summary>The http address Kestrel listens on, or null when URLS is set but has no plain http entry.</summary>
    internal static string? LocalUrl(string? urls, string? httpPorts)
    {
        // A non-empty URLS replaces HTTP_PORTS completely in Kestrel, so HTTP_PORTS only counts when URLS is empty.
        var urlEntries = Split(urls);
        if (urlEntries.Length > 0)
        {
            foreach (var entry in urlEntries)
            {
                if (!entry.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var hostAndPort = entry["http://".Length..].TrimEnd('/');
                var colon = hostAndPort.LastIndexOf(':');
                var port = colon >= 0 && !hostAndPort.EndsWith(']') ? hostAndPort[(colon + 1)..] : "80";
                return $"http://127.0.0.1:{port}/healthz";
            }

            return null;
        }

        var first = Split(httpPorts).FirstOrDefault() ?? "8080";
        return $"http://127.0.0.1:{first}/healthz";
    }

    private static string[] Split(string? value) =>
        (value ?? "").Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
