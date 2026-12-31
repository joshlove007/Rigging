using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Rigging.Web.HomePort;

/// <summary>
/// Reads gate apps and tabs from HomePort's admin API (<c>/api/admin/v1</c>) with a read-only service token, sent as
/// <c>Authorization: Bearer hp_...</c>, the only form that API takes. Never throws for HomePort's or the network's
/// problems: those end up as <see cref="HomePortSnapshot.Problem"/>, in fixed sentences that never include the token,
/// the URL's secrets or anything HomePort wrote (only its stable problem <c>code</c> is read from an error). Redirects
/// aren't followed (the handler set up in <see cref="HomePortSetup"/> turns them off, and a 3xx is a problem).
/// </summary>
public sealed partial class HomePortClient(HttpClient http, TimeProvider time)
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(5);

    internal const string GateAppsPath = "api/admin/v1/gate/apps";

    // A 404 here means this HomePort doesn't offer tabs in its admin API yet (TabsNotOffered), not an error.
    internal const string TabsPath = "api/admin/v1/tabs";
    internal const string CategoriesPath = "api/admin/v1/categories";

    private const int MaxResponseBytes = 4 * 1024 * 1024;
    private const int MaxProblemBytes = 16 * 1024;

    /// <summary>Per request; tests shorten it.</summary>
    internal TimeSpan Timeout { get; init; } = DefaultTimeout;

    public async Task<HomePortSnapshot> FetchAsync(Uri baseUrl, string token, CancellationToken ct)
    {
        var fetchedAt = time.GetUtcNow();
        if (CheckSettings(baseUrl, token) is { } settingsProblem)
        {
            return new HomePortSnapshot(null, null, fetchedAt, settingsProblem);
        }

        var gate = await GetAsync(baseUrl, GateAppsPath, "gate:read", token, ct);
        List<GateApp>? gateApps = null;
        var gateProblem = gate.Problem;
        if (gate.Root is { } gateRoot)
        {
            (gateApps, gateProblem) = HomePortJson.ParseGateApps(gateRoot);
        }
        else if (gate.Status == HttpStatusCode.NotFound)
        {
            gateProblem = "HomePort has no gate apps API at this address (HTTP 404). Check the address; HomePort needs its admin API (/api/admin/v1).";
        }

        // When HomePort couldn't be reached at all, asking again for tabs would only wait out another timeout.
        if (gate.Status is null)
        {
            return new HomePortSnapshot(gateApps, null, fetchedAt, gateProblem, gate.Code);
        }

        var tabsFetch = await GetAsync(baseUrl, TabsPath, "read", token, ct);
        List<Tab>? tabs = null;
        var tabsProblem = tabsFetch.Status == HttpStatusCode.NotFound ? null : tabsFetch.Problem;
        if (tabsFetch.Root is { } tabsRoot)
        {
            // Category names are a nicety: without them tabs still match, they just show no category.
            var categories = await CategoriesAsync(baseUrl, token, ct);
            (tabs, tabsProblem) = HomePortJson.ParseTabs(tabsRoot, categories ?? new Dictionary<int, string>());
            if (tabs is not null && categories is null)
            {
                tabsProblem = "HomePort's tab categories couldn't be read, so tabs show no category.";
            }
        }

        // The same refusal for both (one token) is said once.
        var problem = string.Join(" ", new[] { gateProblem, tabsProblem is null || tabsProblem == gateProblem ? null : $"Tabs: {tabsProblem}" }
            .OfType<string>());
        return new HomePortSnapshot(gateApps, tabs, fetchedAt, problem.Length == 0 ? null : problem, gate.Code,
            TabsNotOffered: tabsFetch.Status == HttpStatusCode.NotFound);
    }

    /// <summary>Category names by <c>categoryId</c>; null when they couldn't be read.</summary>
    private async Task<Dictionary<int, string>?> CategoriesAsync(Uri baseUrl, string token, CancellationToken ct)
    {
        var fetch = await GetAsync(baseUrl, CategoriesPath, "read", token, ct);
        return fetch.Root is { } root ? HomePortJson.ParseCategories(root) : null;
    }

    internal static string? CheckSettings(Uri? baseUrl, string? token)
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

    private async Task<Fetch> GetAsync(Uri baseUrl, string path, string scope, string token, CancellationToken ct)
    {
        var url = new Uri($"{baseUrl.GetLeftPart(UriPartial.Path).TrimEnd('/')}/{path}");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(Timeout);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/problem+json"));

            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            var status = response.StatusCode;
            if (!response.IsSuccessStatusCode)
            {
                var code = await ProblemCodeAsync(response, timeout.Token, ct);
                return new Fetch(null, status, StatusProblem(status, code, scope), code);
            }

            if (response.Content.Headers.ContentLength > MaxResponseBytes)
            {
                return new Fetch(null, status, "HomePort's answer was too large to read.");
            }

            await using var body = await response.Content.ReadAsStreamAsync(timeout.Token);
            using var buffer = new MemoryStream();
            if (!await CopyLimitedAsync(body, buffer, MaxResponseBytes, timeout.Token))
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

    private static async Task<bool> CopyLimitedAsync(Stream from, MemoryStream to, int limit, CancellationToken ct)
    {
        var chunk = new byte[81920];
        int read;
        while ((read = await from.ReadAsync(chunk, ct)) > 0)
        {
            if (to.Length + read > limit)
            {
                return false;
            }

            await to.WriteAsync(chunk.AsMemory(0, read), ct);
        }

        return true;
    }

    /// <summary>
    /// The <c>code</c> of an RFC 9457 problem answer, when it's a well-formed code (lower case, dots and dashes). Nothing
    /// else from the body is read: titles and details are HomePort's words and stay out of Rigging's sentences. The body
    /// is optional: when it can't be read (cut off, or the request's time ran out) the answer is null and the caller
    /// goes by the status it already has. Only <paramref name="callerToken"/> being cancelled propagates.
    /// </summary>
    private static async Task<string?> ProblemCodeAsync(HttpResponseMessage response, CancellationToken ct, CancellationToken callerToken)
    {
        if (response.Content.Headers.ContentType?.MediaType is not ("application/problem+json" or "application/json")
            || response.Content.Headers.ContentLength > MaxProblemBytes)
        {
            return null;
        }

        try
        {
            await using var body = await response.Content.ReadAsStreamAsync(ct);
            using var buffer = new MemoryStream();
            if (!await CopyLimitedAsync(body, buffer, MaxProblemBytes, ct))
            {
                return null;
            }

            buffer.Position = 0;
            using var document = await JsonDocument.ParseAsync(buffer, default, ct);
            return document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("code", out var code)
                && code.ValueKind == JsonValueKind.String
                && code.GetString() is { Length: <= 64 } text
                && ProblemCodeShape().IsMatch(text)
                    ? text
                    : null;
        }
        catch (JsonException)
        {
            return null;
        }
        catch (IOException)
        {
            // HttpIOException included: the body was cut off.
            return null;
        }
        catch (HttpRequestException)
        {
            return null;
        }
        catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
        {
            // The request's own time ran out while reading the body; the status still stands.
            return null;
        }
    }

    [GeneratedRegex("^[a-z][a-z0-9-]*(\\.[a-z0-9-]+)*$")]
    private static partial Regex ProblemCodeShape();

    /// <summary>A fixed sentence for a refused request, by HomePort's problem code first and the status second.</summary>
    private static string StatusProblem(HttpStatusCode status, string? code, string scope) => (code, (int)status) switch
    {
        ("auth.required", _) => "HomePort didn't receive the token (HTTP 401).",
        ("auth.token-refused", _) => "HomePort refused the token: it's unknown, ended or revoked, not allowed from Rigging's address, or its Admin can't sign in (HTTP 401).",
        ("auth.scope", _) => $"The token lacks the {scope} scope (HTTP 403). Give Rigging's token read and gate:read.",
        ("auth.level", _) => "The token's Admin isn't allowed to read this; HomePort's gate API needs an Admin (HTTP 403).",
        ("auth.high-risk", _) => "HomePort wants admin:high for this, which Rigging never uses (HTTP 403).",

        // Only writes get this; Rigging v0 doesn't write, but its plans will (docs/design.md §7.2).
        ("owner.not-yours", _) => "That item isn't Rigging's in HomePort, so Rigging's token may not change it (HTTP 403).",
        ("rate-limited", _) => "HomePort's rate limit was reached; try again in a minute (HTTP 429).",
        (_, >= 300 and < 400) => $"HomePort answered with a redirect (HTTP {(int)status}). Rigging doesn't follow redirects; check the address.",
        (_, 401) => "HomePort didn't accept the token (HTTP 401).",
        (_, 403) => $"The token isn't allowed to read this; it needs the {scope} scope (HTTP 403).",
        (_, 404) => "HomePort doesn't offer this (HTTP 404).",
        ({ } other, _) => $"HomePort answered HTTP {(int)status} ({other}).",
        _ => $"HomePort answered HTTP {(int)status}.",
    };

    private static string TransportProblem(HttpRequestError error) => error switch
    {
        HttpRequestError.NameResolutionError => "HomePort's host name doesn't resolve.",
        HttpRequestError.ConnectionError =>
            "Couldn't connect to HomePort: nothing answered at that address and port. Check that HomePort is running and the address is right.",
        HttpRequestError.SecureConnectionError => "Couldn't set up a secure connection to HomePort (check its certificate).",
        _ => "Couldn't read from HomePort.",
    };

    private readonly record struct Fetch(JsonElement? Root, HttpStatusCode? Status, string? Problem, string? Code = null);
}
