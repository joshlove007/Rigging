using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace Rigging.Web.HomePort;

/// <summary>
/// Reads gate apps and tabs from HomePort with a read-only token. Never throws for HomePort's or the network's
/// problems: those end up as <see cref="HomePortSnapshot.Problem"/>, in fixed sentences that never include the token,
/// the URL's secrets or anything HomePort sent. Redirects aren't followed (the handler set up in
/// <see cref="HomePortSetup"/> turns them off, and a 3xx is reported as a problem).
/// </summary>
public sealed class HomePortClient(HttpClient http, TimeProvider time)
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(5);

    // HomePort's endpoints are provisional until its admin API is final (docs/design.md §11). Gate apps ship first
    // under v2 and later also under the admin API; the admin path is preferred, v2 is the fallback on a 404.
    internal static readonly string[] GateAppsPaths = ["api/admin/v1/gate/apps", "api/v2/gate/apps"];
    internal const string TabsPath = "api/admin/v1/tabs";

    private const int MaxResponseBytes = 4 * 1024 * 1024;

    /// <summary>Per request; tests shorten it.</summary>
    internal TimeSpan Timeout { get; init; } = DefaultTimeout;

    public async Task<HomePortSnapshot> FetchAsync(Uri baseUrl, string token, CancellationToken ct)
    {
        var fetchedAt = time.GetUtcNow();
        if (CheckSettings(baseUrl, token) is { } settingsProblem)
        {
            return new HomePortSnapshot(null, null, fetchedAt, settingsProblem);
        }

        Fetch gate = default;
        string? gatePath = null;
        foreach (var path in GateAppsPaths)
        {
            gate = await GetAsync(baseUrl, path, token, ct);
            if (gate.Status != HttpStatusCode.NotFound)
            {
                gatePath = gate.Status is null ? null : $"/{path}";
                break;
            }
        }

        List<GateApp>? gateApps = null;
        var gateProblem = gate.Problem;
        if (gate.Root is { } gateRoot)
        {
            (gateApps, gateProblem) = HomePortJson.ParseGateApps(gateRoot);
        }
        else if (gate.Status == HttpStatusCode.NotFound)
        {
            gateProblem = "HomePort has no gate apps at this address (HTTP 404). Check the address and HomePort's version.";
        }

        // When HomePort couldn't be reached at all, asking again for tabs would only wait out another timeout.
        if (gate.Status is null)
        {
            return new HomePortSnapshot(gateApps, null, fetchedAt, gateProblem, gatePath);
        }

        var tabsFetch = await GetAsync(baseUrl, TabsPath, token, ct);
        List<Tab>? tabs = null;
        var tabsProblem = tabsFetch.Status == HttpStatusCode.NotFound ? null : tabsFetch.Problem;
        if (tabsFetch.Root is { } tabsRoot)
        {
            (tabs, tabsProblem) = HomePortJson.ParseTabs(tabsRoot);
        }

        var problem = string.Join(" ", new[] { gateProblem, tabsProblem is null ? null : $"Tabs: {tabsProblem}" }.OfType<string>());
        return new HomePortSnapshot(gateApps, tabs, fetchedAt, problem.Length == 0 ? null : problem, gatePath);
    }

    private static string? CheckSettings(Uri? baseUrl, string? token)
    {
        if (baseUrl is not { IsAbsoluteUri: true } || (baseUrl.Scheme != Uri.UriSchemeHttps && baseUrl.Scheme != Uri.UriSchemeHttp))
        {
            return "The HomePort address must be an absolute http or https URL.";
        }

        if (baseUrl.UserInfo.Length > 0)
        {
            return "The HomePort address mustn't contain a user name or password.";
        }

        if (string.IsNullOrEmpty(token))
        {
            return "No HomePort token is set.";
        }

        // A token goes into a header as is; refuse anything that could break the header rather than echo it in an error.
        return token.All(c => c is > ' ' and < (char)127) ? null : "The HomePort token contains characters that can't be sent.";
    }

    private async Task<Fetch> GetAsync(Uri baseUrl, string path, string token, CancellationToken ct)
    {
        var url = new Uri($"{baseUrl.GetLeftPart(UriPartial.Path).TrimEnd('/')}/{path}");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(Timeout);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            var status = response.StatusCode;
            if (!response.IsSuccessStatusCode)
            {
                return new Fetch(null, status, StatusProblem(status));
            }

            if (response.Content.Headers.ContentLength > MaxResponseBytes)
            {
                return new Fetch(null, status, "HomePort's answer was too large to read.");
            }

            await using var body = await response.Content.ReadAsStreamAsync(timeout.Token);
            using var buffer = new MemoryStream();
            if (!await CopyLimitedAsync(body, buffer, timeout.Token))
            {
                return new Fetch(null, status, "HomePort's answer was too large to read.");
            }

            buffer.Position = 0;
            using var document = await JsonDocument.ParseAsync(buffer, default, timeout.Token);
            return new Fetch(document.RootElement.Clone(), status, null);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new Fetch(null, null, $"HomePort didn't answer within {Timeout.TotalSeconds:0.#} seconds.");
        }
        catch (HttpRequestException e)
        {
            return new Fetch(null, null, TransportProblem(e.HttpRequestError));
        }
        catch (IOException)
        {
            // Includes HttpIOException: the connection broke while the answer was being read.
            return new Fetch(null, null, "The connection to HomePort broke while reading its answer.");
        }
        catch (JsonException)
        {
            return new Fetch(null, HttpStatusCode.OK, "HomePort's answer wasn't JSON.");
        }
    }

    private static async Task<bool> CopyLimitedAsync(Stream from, MemoryStream to, CancellationToken ct)
    {
        var chunk = new byte[81920];
        int read;
        while ((read = await from.ReadAsync(chunk, ct)) > 0)
        {
            if (to.Length + read > MaxResponseBytes)
            {
                return false;
            }

            await to.WriteAsync(chunk.AsMemory(0, read), ct);
        }

        return true;
    }

    private static string StatusProblem(HttpStatusCode status) => (int)status switch
    {
        >= 300 and < 400 => $"HomePort answered with a redirect (HTTP {(int)status}). Rigging doesn't follow redirects; check the address.",
        401 => "HomePort didn't accept the token (HTTP 401).",
        403 => "The token isn't allowed to read this (HTTP 403).",
        404 => "HomePort doesn't offer this (HTTP 404).",
        _ => $"HomePort answered HTTP {(int)status}.",
    };

    private static string TransportProblem(HttpRequestError error) => error switch
    {
        HttpRequestError.NameResolutionError => "HomePort's host name doesn't resolve.",
        HttpRequestError.ConnectionError => "Couldn't connect to HomePort.",
        HttpRequestError.SecureConnectionError => "Couldn't set up a secure connection to HomePort (check its certificate).",
        _ => "Couldn't read from HomePort.",
    };

    private readonly record struct Fetch(JsonElement? Root, HttpStatusCode? Status, string? Problem);
}
