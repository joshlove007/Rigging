using System.Net;
using System.Text;
using System.Text.Json;

namespace Rigging.Agent.Library;

/// <summary>
/// A deploy that didn't work. <see cref="Exception.Message"/> is a fixed sentence that may go to the control plane;
/// <see cref="Detail"/> is Arcane's own words, shown only on the host.
/// </summary>
internal sealed class ArcaneException(string message, string? detail = null) : Exception(message)
{
    public string? Detail { get; } = detail;
}

/// <summary>
/// The two calls of Arcane's API (v3) an install needs: create the project, then <c>up</c> it
/// (<c>/api/agents/{environment}/projects</c>).
/// </summary>
internal sealed class ArcaneClient(HttpClient http, Uri url, string environment, string apiKey)
{
    private readonly string _projects =
        $"{url.AbsoluteUri.TrimEnd('/')}/api/agents/{Uri.EscapeDataString(environment)}/projects";

    /// <summary>No redirects, so the key only ever goes to the configured address.</summary>
    public static HttpMessageHandler CreateHandler() => new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false };

    /// <summary>Creates a stopped project from exactly this compose text and returns its id.</summary>
    public async Task<string> CreateProjectAsync(string name, string compose, CancellationToken ct)
    {
        var project = JsonSerializer.Serialize(new { name, composeContent = compose });
        using var form = new MultipartFormDataContent
        {
            { new StringContent(project, Encoding.UTF8), "project" },
            { new StringContent("""{"fileChanges":[]}""", Encoding.UTF8), "manifest" },
        };
        using var response = await SendAsync(_projects, form, ct);
        var body = await response.Content.ReadAsStringAsync(ct);
        try
        {
            using var document = JsonDocument.Parse(body);
            if (document.RootElement.GetProperty("data").GetProperty("id").GetString() is { Length: > 0 } id)
            {
                return id;
            }
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            // Not Arcane's answer; reported below.
        }

        throw new ArcaneException("Arcane's answer to creating the project made no sense. Check RIGGING_ARCANE_URL.");
    }

    /// <summary>Runs <c>up</c> and follows Arcane's progress stream until it says done.</summary>
    public async Task UpAsync(string projectId, TextWriter progress, CancellationToken ct)
    {
        using var options = new StringContent("""{"pullPolicy":"missing"}""", Encoding.UTF8, "application/json");
        using var response = await SendAsync($"{_projects}/{Uri.EscapeDataString(projectId)}/deploy?action=up", options, ct);
        using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(ct));
        var done = false;
        while (await reader.ReadLineAsync(ct) is { } line)
        {
            try
            {
                using var document = JsonDocument.Parse(line);
                var root = document.RootElement;
                if (root.TryGetProperty("error", out var error) && error.ValueKind != JsonValueKind.Null)
                {
                    throw new ArcaneException("Arcane couldn't deploy the project. Its log there says why.", error.ToString());
                }

                done |= root.TryGetProperty("done", out var flag) && flag.ValueKind == JsonValueKind.True;
                if (root.TryGetProperty("status", out var status) && status.ValueKind == JsonValueKind.String)
                {
                    var text = "  " + ReadCommands.TerminalSafe(status.GetString()!);
                    await progress.WriteLineAsync(text.AsMemory(), ct);
                }
            }
            catch (Exception e) when (e is JsonException or InvalidOperationException)
            {
                // A line that isn't a progress object says nothing either way.
            }
        }

        if (!done)
        {
            throw new ArcaneException("Arcane's deploy stream ended without saying it finished. Check the project in Arcane.");
        }
    }

    private async Task<HttpResponseMessage> SendAsync(string address, HttpContent content, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, address) { Content = content };
        request.Headers.Add("X-API-Key", apiKey);
        var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (response.IsSuccessStatusCode)
        {
            return response;
        }

        using (response)
        {
            var detail = await response.Content.ReadAsStringAsync(ct);
            throw new ArcaneException(response.StatusCode switch
            {
                HttpStatusCode.Unauthorized => "Arcane didn't accept the API key.",
                HttpStatusCode.Forbidden => "The Arcane key isn't allowed to create and deploy projects on that environment.",
                HttpStatusCode.Conflict => "Arcane already has a project with that name.",
                HttpStatusCode.NotFound => "Arcane has no such environment or address. Rigging needs Arcane 3.",
                _ => $"Arcane refused the request (HTTP {(int)response.StatusCode}).",
            }, $"HTTP {(int)response.StatusCode} {detail[..Math.Min(detail.Length, 2000)]}");
        }
    }
}
