using System.Net;
using System.Text;
using System.Text.Json;
using Rigging.Contracts;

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
/// The calls of Arcane's API (v3) Rigging makes, under <c>/api/agents/{environment}</c>.
/// </summary>
internal sealed class ArcaneClient(HttpClient http, Uri url, string environment, string apiKey)
{
    private readonly string _projects =
        $"{url.AbsoluteUri.TrimEnd('/')}/api/agents/{Uri.EscapeDataString(environment)}/projects";

    private readonly string _containers =
        $"{url.AbsoluteUri.TrimEnd('/')}/api/agents/{Uri.EscapeDataString(environment)}/containers";

    /// <summary>No redirects, so the key only ever goes to the configured address.</summary>
    public static HttpMessageHandler CreateHandler() => new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false };

    /// <summary>How many projects there are: enough to prove the address, the key and the environment.</summary>
    public async Task<int> CountProjectsAsync(CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Get, $"{_projects}?start=0&limit=1", null, "projects:list", ct);
        try
        {
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            var root = document.RootElement;
            return root.TryGetProperty("pagination", out var page) && page.TryGetProperty("totalItems", out var total)
                ? total.GetInt32()
                : root.GetProperty("data").GetArrayLength();
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
        {
            throw new ArcaneException("Arcane's answer made no sense. Check its address.");
        }
    }

    /// <summary>The projects in the environment, at most 1000.</summary>
    public async Task<IReadOnlyList<ArcaneProject>> ListProjectsAsync(CancellationToken ct)
    {
        const int Page = 100;
        var projects = new List<ArcaneProject>();
        for (var start = 0; start < 1000; start += Page)
        {
            using var response = await SendAsync(HttpMethod.Get, $"{_projects}?start={start}&limit={Page}", null, "projects:list", ct);
            try
            {
                using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
                var data = document.RootElement.GetProperty("data");
                if (data.ValueKind == JsonValueKind.Null)
                {
                    break;
                }

                foreach (var item in data.EnumerateArray())
                {
                    projects.Add(new ArcaneProject(
                        item.GetProperty("id").GetString()!,
                        item.GetProperty("name").GetString()!,
                        Text(item, "status") ?? "unknown",
                        Number(item, "serviceCount"),
                        Number(item, "runningCount"),
                        Text(item, "dirName"),
                        Text(item, "composeName")));
                }

                if (data.GetArrayLength() < Page)
                {
                    break;
                }
            }
            catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
            {
                throw new ArcaneException("Arcane's answer made no sense. Check its address.");
            }
        }

        return projects;

        static string? Text(JsonElement item, string name) =>
            item.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

        static int Number(JsonElement item, string name) =>
            item.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n) ? n : 0;
    }

    /// <summary>The project's compose file and <c>.env</c>.</summary>
    public async Task<(string? FileName, string? Compose, string? Env)> ComposeAsync(string projectId, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Get, $"{_projects}/{Uri.EscapeDataString(projectId)}/compose", null,
            "projects:read", ct);
        try
        {
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            var data = document.RootElement.GetProperty("data");
            string? Text(string name) =>
                data.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            return (Text("composeFileName"), Text("composeContent"), Text("envContent"));
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            throw new ArcaneException("Arcane's answer made no sense. Check its address.");
        }
    }

    /// <summary><c>start</c>, <c>stop</c> or <c>restart</c> one container.</summary>
    public async Task ContainerActionAsync(string containerId, string action, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Post,
            $"{_containers}/{Uri.EscapeDataString(containerId)}?action={action}", null, $"containers:{action}", ct);
    }

    /// <summary>Pulls the container's image and recreates it.</summary>
    public async Task RedeployContainerAsync(string containerId, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Post,
            $"{_containers}/{Uri.EscapeDataString(containerId)}/redeploy", null, "containers:redeploy", ct);
    }

    /// <summary>Creates a stopped project from exactly this compose text (and <c>.env</c>) and returns its id.</summary>
    public async Task<string> CreateProjectAsync(string name, string compose, CancellationToken ct, string? env = null)
    {
        var project = env is null
            ? JsonSerializer.Serialize(new { name, composeContent = compose })
            : JsonSerializer.Serialize(new { name, composeContent = compose, envContent = env });
        using var form = new MultipartFormDataContent
        {
            { new StringContent(project, Encoding.UTF8), "project" },
            { new StringContent("""{"fileChanges":[]}""", Encoding.UTF8), "manifest" },
        };
        using var response = await SendAsync(HttpMethod.Post, _projects, form, "projects:create", ct);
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

        throw new ArcaneException("Arcane's answer to creating the project made no sense. Check its address.");
    }

    /// <summary>Runs <c>up</c> and follows Arcane's progress stream until it says done.</summary>
    public Task UpAsync(string projectId, TextWriter progress, CancellationToken ct) =>
        DeployAsync(projectId, "up", """{"pullPolicy":"missing"}""", progress, ct);

    /// <summary>Pulls the project's images and recreates it.</summary>
    public Task RedeployAsync(string projectId, TextWriter progress, CancellationToken ct) =>
        DeployAsync(projectId, "redeploy", "{}", progress, ct);

    private async Task DeployAsync(string projectId, string action, string body, TextWriter progress, CancellationToken ct)
    {
        using var options = new StringContent(body, Encoding.UTF8, "application/json");
        using var response = await SendAsync(HttpMethod.Post,
            $"{_projects}/{Uri.EscapeDataString(projectId)}/deploy?action={action}", options, "projects:deploy", ct);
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

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method, string address, HttpContent? content, string permission, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, address) { Content = content };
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
                HttpStatusCode.Forbidden =>
                    $"The Arcane API key lacks the {permission} permission on environment {environment}. Add it in Arcane.",
                HttpStatusCode.Conflict => "Arcane already has a project with that name.",
                HttpStatusCode.NotFound => "Arcane has no such environment or address. Rigging needs Arcane 3.",
                _ => $"Arcane refused the request (HTTP {(int)response.StatusCode}).",
            }, $"HTTP {(int)response.StatusCode} {detail[..Math.Min(detail.Length, 2000)]}");
        }
    }
}
