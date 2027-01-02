using System.Net;
using System.Text;
using System.Text.Json;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>
/// A deploy that didn't work. <see cref="Exception.Message"/> is a fixed sentence that may go to the control plane;
/// <see cref="Detail"/> is Arcane's own words, shown only on the host.
/// </summary>
internal sealed class ArcaneException(string message, string? detail = null, bool notFound = false, HttpStatusCode? status = null)
    : Exception(message)
{
    /// <summary>What Arcane answered with; null when the trouble wasn't its status.</summary>
    public HttpStatusCode? Status { get; } = status;

    public string? Detail { get; } = detail;

    /// <summary>Arcane answered 404: what was asked for, or the whole route, isn't there.</summary>
    public bool NotFound { get; } = notFound;
}

/// <summary>
/// No connection to Arcane at all. Still an <see cref="HttpRequestException"/>, for the callers that word it themselves;
/// a job says this message, so it isn't taken for Docker's failure.
/// </summary>
internal sealed class ArcaneUnreachableException(Uri url, HttpRequestException inner) : HttpRequestException(
    inner.HttpRequestError,
    // Authority leaves out any user name and password in the address.
    $"The agent couldn't reach Arcane at {url.Scheme}://{url.Authority}. Check that it's running and that this host can reach "
    + "that address; the address is in Settings under Container managers.",
    inner);

/// <summary>
/// The calls of Arcane's API (v3) Rigging makes, under <c>/api/agents/{environment}</c>.
/// </summary>
internal sealed class ArcaneClient(HttpClient http, Uri url, string environment, string apiKey)
{
    private readonly string _projects =
        $"{url.AbsoluteUri.TrimEnd('/')}/api/agents/{Uri.EscapeDataString(environment)}/projects";

    private readonly string _containers =
        $"{url.AbsoluteUri.TrimEnd('/')}/api/agents/{Uri.EscapeDataString(environment)}/containers";

    private readonly string _environment =
        $"{url.AbsoluteUri.TrimEnd('/')}/api/agents/{Uri.EscapeDataString(environment)}";

    private readonly string _volumes =
        $"{url.AbsoluteUri.TrimEnd('/')}/api/agents/{Uri.EscapeDataString(environment)}/volumes";

    // The newest runs are enough: coverage is about the last one that worked.
    private const int Runs = 50;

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

    /// <summary>Whether the environment has this container: the proof that it's the same Docker as the agent's.</summary>
    public async Task<bool> HasContainerAsync(string containerId, CancellationToken ct)
    {
        try
        {
            using var response = await SendAsync(HttpMethod.Get, $"{_containers}/{Uri.EscapeDataString(containerId)}", null,
                "containers:read", ct);
            return true;
        }
        catch (ArcaneException e) when (e.NotFound)
        {
            return false;
        }
    }

    /// <summary>Removes images no container uses: only the untagged ones, or all of them.</summary>
    /// <returns>The bytes Arcane says it freed, or null when it doesn't say.</returns>
    public async Task<long?> PruneImagesAsync(bool all, CancellationToken ct)
    {
        using var options = new StringContent(all ? """{"mode":"all"}""" : """{"mode":"dangling"}""", Encoding.UTF8, "application/json");
        // The query says it too: Arcane removes every unused image when it's told nothing.
        using var response = await SendAsync(HttpMethod.Post, $"{_environment}/images/prune{(all ? "" : "?dangling=true")}", options,
            "images:prune", ct);
        try
        {
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            return document.RootElement.GetProperty("data").TryGetProperty("spaceReclaimed", out var freed) && freed.TryGetInt64(out var bytes)
                ? bytes
                : null;
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
        {
            throw new ArcaneException("Arcane's answer made no sense. Check its address.");
        }
    }

    /// <summary>
    /// Starts Arcane's clean-up of the build cache nothing uses. The request names the build cache alone, so containers,
    /// images, networks and volumes aren't touched. Arcane carries on after it answers.
    /// </summary>
    public async Task PruneBuildCacheAsync(CancellationToken ct)
    {
        using var options = new StringContent("""{"buildCache":{"mode":"unused"}}""", Encoding.UTF8, "application/json");
        using var response = await SendAsync(HttpMethod.Post, $"{_environment}/system/prune", options, "system:prune", ct);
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

    /// <summary>Takes a project down and deletes it and its files. Its volumes stay.</summary>
    public async Task DestroyProjectAsync(string projectId, CancellationToken ct)
    {
        using var content = new StringContent("""{"removeFiles":true,"removeVolumes":false}""", Encoding.UTF8, "application/json");
        using var response = await SendAsync(HttpMethod.Delete, $"{_projects}/{Uri.EscapeDataString(projectId)}", content,
            "projects:delete", ct);
    }

    /// <summary>Runs <c>up</c> and follows Arcane's progress stream until it says done.</summary>
    public Task UpAsync(string projectId, TextWriter progress, CancellationToken ct) =>
        DeployAsync(projectId, "up", """{"pullPolicy":"missing"}""", progress, ct);

    /// <summary>Pulls the project's images and recreates it.</summary>
    public Task RedeployAsync(string projectId, TextWriter progress, CancellationToken ct) =>
        DeployAsync(projectId, "redeploy", "{}", progress, ct);

    /// <summary>Downloads the project's images and changes nothing else.</summary>
    public Task PullAsync(string projectId, CancellationToken ct) => DeployAsync(projectId, "pull", "{}", TextWriter.Null, ct);

    /// <summary>The project's backups, newest first. Arcane has these from 3.2.</summary>
    public async Task<IReadOnlyList<ArcaneRun>> ProjectBackupsAsync(string projectId, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Get,
            $"{_projects}/{Uri.EscapeDataString(projectId)}/backups?start=0&limit={Runs}", null, "projects:read", ct, NoBackupApi);
        return ArcaneRun.ReadList(await response.Content.ReadAsStringAsync(ct));
    }

    public async Task<ArcaneRun> ProjectBackupAsync(string projectId, string backupId, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Get,
            $"{_projects}/{Uri.EscapeDataString(projectId)}/backups/{Uri.EscapeDataString(backupId)}", null, "projects:read", ct,
            NoBackupApi);
        return ArcaneRun.ReadOne(await response.Content.ReadAsStringAsync(ct));
    }

    public async Task<IReadOnlyList<ArcaneRun>> VolumeBackupsAsync(string volume, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Get,
            $"{_volumes}/{Uri.EscapeDataString(volume)}/backups?start=0&limit={Runs}&sort=createdAt&order=desc", null,
            "volumes:read", ct, NoBackupApi);
        return ArcaneRun.ReadList(await response.Content.ReadAsStringAsync(ct));
    }

    /// <summary>What a project backup can include: each volume's and bind mount's key.</summary>
    public async Task<IReadOnlyList<ArcaneProjectVolume>> ProjectBackupOptionsAsync(string projectId, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Get,
            $"{_projects}/{Uri.EscapeDataString(projectId)}/backup-options", null, "projects:backup", ct, NoBackupApi);
        return ArcaneRun.ReadOptions(await response.Content.ReadAsStringAsync(ct));
    }

    /// <summary>Starts a backup of a project's files and volumes and returns it, still running.</summary>
    /// <param name="volumes">The compose keys to include; null leaves Arcane's own choice (every named volume).</param>
    public async Task<ArcaneRun> StartProjectBackupAsync(
        string projectId, bool stopContainers, ArcaneRun? like, IReadOnlyList<string>? volumes, CancellationToken ct)
    {
        var body = new Dictionary<string, object>(StringComparer.Ordinal) { ["stopContainers"] = stopContainers };
        AddDestination(body, like);
        if (volumes is not null)
        {
            body["volumes"] = volumes;
        }

        using var content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        using var response = await SendAsync(HttpMethod.Post, $"{_projects}/{Uri.EscapeDataString(projectId)}/backups", content,
            stopContainers ? "projects:backup (and projects:down, projects:deploy to stop the app)" : "projects:backup", ct,
            NoBackupApi, BackupBusy);
        return ArcaneRun.ReadOne(await response.Content.ReadAsStringAsync(ct));
    }

    public async Task<ArcaneRun> StartVolumeBackupAsync(string volume, ArcaneRun? like, CancellationToken ct)
    {
        var body = new Dictionary<string, object>(StringComparer.Ordinal);
        AddDestination(body, like);
        using var content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        using var response = await SendAsync(HttpMethod.Post, $"{_volumes}/{Uri.EscapeDataString(volume)}/backups", content,
            "volumes:backup", ct, NoBackupApi, BackupBusy);
        return ArcaneRun.ReadOne(await response.Content.ReadAsStringAsync(ct));
    }

    private const string NoBackupApi = "Arcane has no backups here: check the environment, and that Arcane is 3.2 or newer.";

    private const string BackupBusy = "Arcane is already backing that up, or changing it. Try again when it's done.";

    // A copy off this host is made again when the last backup had one.
    private static void AddDestination(Dictionary<string, object> body, ArcaneRun? like)
    {
        if (like is { RemoteDestination: { } remote })
        {
            body["destination"] = like.Destination;
            body["s3DestinationId"] = remote;
        }
    }

    private async Task DeployAsync(string projectId, string action, string body, TextWriter progress, CancellationToken ct)
    {
        using var options = new StringContent(body, Encoding.UTF8, "application/json");
        using var response = await SendAsync(HttpMethod.Post,
            $"{_projects}/{Uri.EscapeDataString(projectId)}/deploy?action={action}", options, "projects:deploy", ct,
            completion: HttpCompletionOption.ResponseHeadersRead);
        using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(ct));
        var done = false;
        while (await NextLineAsync(reader, ct) is { } line)
        {
            try
            {
                using var document = JsonDocument.Parse(line);
                var root = document.RootElement;
                if (root.TryGetProperty("error", out var error) && error.ValueKind != JsonValueKind.Null)
                {
                    throw new ArcaneException(action == "pull"
                        ? "Arcane couldn't download the image. Its log there says why."
                        : "Arcane couldn't deploy the project. Its log there says why.", error.ToString());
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

    private static async Task<string?> NextLineAsync(StreamReader reader, CancellationToken ct)
    {
        try
        {
            return await reader.ReadLineAsync(ct);
        }
        catch (Exception e) when (e is HttpRequestException or IOException)
        {
            throw new ArcaneException("The connection to Arcane dropped before it finished. Check the project in Arcane.", e.Message);
        }
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method, string address, HttpContent? content, string permission, CancellationToken ct,
        string? notFound = null, string? conflict = null, HttpCompletionOption completion = HttpCompletionOption.ResponseContentRead)
    {
        using var request = new HttpRequestMessage(method, address) { Content = content };
        request.Headers.Add("X-API-Key", apiKey);
        HttpResponseMessage response;
        try
        {
            // The whole answer by default, so one that's cut off is caught here too. A deploy's is a progress stream.
            response = await http.SendAsync(request, completion, ct);
        }
        catch (HttpRequestException e)
        {
            throw new ArcaneUnreachableException(url, e);
        }

        if (response.IsSuccessStatusCode)
        {
            return response;
        }

        using (response)
        {
            string detail;
            try
            {
                detail = await response.Content.ReadAsStringAsync(ct);
            }
            catch (Exception e) when (e is HttpRequestException or IOException)
            {
                // The status says what went wrong; a body that's cut off only adds to the log.
                detail = e.Message;
            }

            throw new ArcaneException(response.StatusCode switch
            {
                HttpStatusCode.Unauthorized => "Arcane didn't accept the API key.",
                HttpStatusCode.Forbidden =>
                    $"The Arcane API key lacks the {permission} permission on environment {environment}. Add it in Arcane.",
                HttpStatusCode.Conflict => conflict ?? "Arcane already has a project with that name.",
                HttpStatusCode.NotFound => notFound ?? "Arcane has no such environment or address. Rigging needs Arcane 3.",
                _ => $"Arcane refused the request (HTTP {(int)response.StatusCode}).",
            }, $"HTTP {(int)response.StatusCode} {detail[..Math.Min(detail.Length, 2000)]}",
                response.StatusCode == HttpStatusCode.NotFound, response.StatusCode);
        }
    }
}
