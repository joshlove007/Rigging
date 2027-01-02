using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Rigging.Web.HomePort;

namespace Rigging.Web.Wiring;

/// <summary>
/// What the admin asked for. <see cref="Group"/> is a HomePort group level (0 is Admins only) and <see cref="Access"/>
/// the gate's mode: <c>gate</c> (sign in), <c>lan</c> (no sign-in on the LAN), <c>lan-only</c> or <c>open</c>.
/// </summary>
public sealed record WireForm(
    string Host, string Upstream, int Group, string TabName, string? Category, string Image,
    string Access = "gate", bool Gate = true, bool Tab = true);

public static class WireAccess
{
    public const string SignIn = "gate";
    public const string LanOpen = "lan";
    public const string LanOnly = "lan-only";
    public const string Public = "open";

    public static readonly IReadOnlyList<string> All = [SignIn, LanOpen, LanOnly, Public];

    /// <summary>The access mode's name in the suite glossary (OwnWaters docs/glossary.md, D2).</summary>
    public static string Name(string access) => access switch
    {
        LanOpen => "No sign-in at home, sign-in from outside",
        LanOnly => "Only from home, no sign-in",
        Public => "Anyone on the internet, no sign-in",
        _ => "Everyone signs in",
    };

    /// <summary>The mode, and who gets in where a sign-in is asked for, for a plan's line.</summary>
    public static string Describe(string access, int group)
    {
        var who = group == 0 ? "Admins only" : $"group level {group} and above";
        var name = Name(access).ToLowerInvariant();
        return access is LanOnly or Public ? name : $"{name} (who gets in: {who})";
    }
}

/// <summary>A plan ready to send, with one line per change for the preview.</summary>
public sealed record PlanDraft(string ClientRef, JsonObject Body, IReadOnlyList<string> Lines);

/// <summary>Neither a draft nor a problem means there's nothing left to do.</summary>
public sealed record Drafted(PlanDraft? Draft, string? Problem = null);

/// <param name="Direct">Rigging applied it with HomePort's direct writes, so there's no plan to follow.</param>
public sealed record PlanRef(string ClientRef, string? PlanId = null, string? ApprovalUrl = null, bool Direct = false);

/// <summary>What <see cref="WiringService.ApplyAsync"/> did: <see cref="Remaining"/> is what still needs a plan.</summary>
/// <param name="Definite">False when a write's answer was lost, so it may have been made.</param>
public sealed record Applied(int Done, PlanDraft? Remaining, string? Problem = null, bool Definite = true);

/// <summary>
/// A null <see cref="Plan"/> means HomePort made nothing. A plan without an id means the answer was lost: polling finds
/// it by its clientRef.
/// </summary>
public sealed record Sent(PlanRef? Plan, string? Problem = null);

/// <summary><see cref="Status"/> is HomePort's, or "missing" when it has no such plan; null when it couldn't be read.</summary>
public sealed record Polled(PlanRef Plan, string? Status, string? Problem = null);

public sealed record HomePortGroup(int Id, string Name);

/// <summary>
/// HomePort's side of wiring an app: a gate route and a tab in front of it, or their removal, applied directly when the
/// token's scopes allow and otherwise through a config plan a person approves in HomePort.
/// </summary>
public sealed partial class WiringService(HttpClient http, HomePortClient homePort)
{
    public const string ScopesProblem =
        "The HomePort token lacks a scope rigging needs. Make a service token owned by rigging with the read, gate:read, " +
        "config:plan and gate:write scopes, and replace the HomePort service token in Settings.";

    private const string PlansPath = "api/admin/v1/plans";

    /// <summary>
    /// The groups who can get in. <c>Problem</c> says why HomePort couldn't be used at all: no answer, not an answer,
    /// a refused token or an error of its own. Any other refusal only leaves the groups out.
    /// </summary>
    public async Task<(IReadOnlyList<HomePortGroup> Groups, string? Problem)> GroupsAsync(Uri url, string token, CancellationToken ct)
    {
        var answer = await SendAsync(HttpMethod.Get, url, token, "api/admin/v1/groups", null, ct);
        var groups = (Items(answer.Json) ?? [])
            .Select(g => (Id: Number(g, "id"), Name: Text(g, "name")))
            .Where(g => g.Id is > 0 and <= 998 && g.Name is not null)
            .Select(g => new HomePortGroup(g.Id!.Value, $"{g.Name} and above"));
        var problem = answer.Problem is not null || (int?)answer.Status is 401 or >= 500
            ? Refusal(answer)
            : null;
        return ([new HomePortGroup(0, "Admins only"), .. groups.OrderBy(g => g.Id)], problem);
    }

    public async Task<Drafted> DraftWireAsync(Uri url, string token, WireForm form, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(form);
        var host = form.Host.Trim().TrimEnd('.').ToLowerInvariant();
        var upstream = form.Upstream.Trim();
        var name = form.TabName.Trim();
        var category = string.IsNullOrWhiteSpace(form.Category) ? null : form.Category.Trim();
        if (!HostShape().IsMatch(host))
        {
            return new(null, "The host name must be a full name like app.example.com.");
        }

        if (form.Gate && (!Uri.TryCreate(upstream, UriKind.Absolute, out var target) || target.Scheme is not ("http" or "https")
            || target.UserInfo.Length + target.Query.Length + target.Fragment.Length > 0))
        {
            return new(null, "The upstream must be an address like http://192.168.0.20:8080.");
        }

        if (name.Length is 0 or > 50 || category?.Length > 50)
        {
            return new(null, "The tab name is needed, and it and the category are at most 50 characters.");
        }

        if (!WireAccess.All.Contains(form.Access))
        {
            return new(null, "Choose who gets in.");
        }

        // An import updates an app that already has the host, so it has to be known that none does.
        var snapshot = await homePort.FetchAsync(url, token, ct);
        if (snapshot.GateApps is not { } gateApps)
        {
            return new(null, HomePortCheck.Problem(snapshot) ?? "Rigging couldn't read HomePort's gate apps.");
        }

        if (form.Gate && gateApps.Any(a => a.Host == host))
        {
            return new(null, $"HomePort's gate already has an app at {host}. Choose another host name.");
        }

        if (form.Tab && snapshot.Tabs?.Any(t => string.Equals(t.Name, name, StringComparison.OrdinalIgnoreCase)) == true)
        {
            return new(null, $"HomePort already has a tab named {name}. Choose another name.");
        }

        var clientRef = NewRef("wire");

        // Reading plans needs config:plan, so a token without it is told before the preview. gate:write shows on create.
        var probe = await SendAsync(HttpMethod.Get, url, token, $"{PlansPath}?clientRef={clientRef}", null, ct);
        if (probe.Json is null)
        {
            return new(null, Refusal(probe));
        }

        var lines = new List<string>();
        var steps = new JsonArray();
        if (form.Gate)
        {
            lines.Add($"Gate app {host} → {upstream}, {WireAccess.Describe(form.Access, form.Group)}");
            steps.Add((JsonNode)new JsonObject
            {
                ["op"] = "gate.import",
                ["body"] = new JsonObject
                {
                    ["format"] = "homeport-gate/1.1",
                    ["apps"] = new JsonArray(new JsonObject
                    {
                        ["host"] = host,
                        ["upstream"] = upstream,
                        ["mode"] = form.Access,
                        ["group"] = form.Group,
                        ["identityHeaders"] = false,
                        // The tab opens inside HomePort, which apps that refuse frames would otherwise break.
                        ["framing"] = "allow-homeport",
                        ["ownerRef"] = clientRef,
                    }),
                },
            });
        }

        if (form.Tab && category is not null)
        {
            var answer = await SendAsync(HttpMethod.Get, url, token, HomePortClient.CategoriesPath, null, ct);
            if (answer.Json is null)
            {
                return new(null, Refusal(answer));
            }

            var existing = (Items(answer.Json) ?? []).Select(c => Text(c, "name"))
                .FirstOrDefault(n => string.Equals(n, category, StringComparison.OrdinalIgnoreCase));
            if (existing is null)
            {
                steps.Add((JsonNode)new JsonObject
                {
                    ["op"] = "category.create",
                    ["body"] = new JsonObject { ["name"] = category, ["image"] = form.Image, ["ownerRef"] = clientRef },
                });
                lines.Add($"New category {category}");
            }

            category = existing ?? category;
        }

        if (form.Tab)
        {
            var tab = new JsonObject
            {
                ["op"] = "tab.create",
                ["body"] = new JsonObject
                {
                    ["name"] = name,
                    ["url"] = $"https://{host}/",
                    ["image"] = form.Image,
                    ["group"] = form.Group,
                    ["ownerRef"] = clientRef,
                },
            };
            if (category is not null)
            {
                tab["category"] = category;
            }

            steps.Add((JsonNode)tab);
            lines.Add($"Tab {name} → https://{host}/" + (category is null ? "" : $" in {category}"));
        }

        var body = new JsonObject { ["clientRef"] = clientRef, ["note"] = $"Rigging: rig {name} at {host}", ["steps"] = steps };
        return new(new PlanDraft(clientRef, body, lines));
    }

    /// <summary>The portal's tab categories, by name.</summary>
    public async Task<IReadOnlyList<string>> CategoriesAsync(Uri url, string token, CancellationToken ct)
    {
        var answer = await SendAsync(HttpMethod.Get, url, token, HomePortClient.CategoriesPath, null, ct);
        return [.. (Items(answer.Json) ?? []).Select(c => Text(c, "name")).OfType<string>()];
    }

    /// <summary>
    /// Deletes of the gate app and tab that carry <paramref name="ownerRef"/>, the gate app first. A category stays.
    /// </summary>
    public async Task<Drafted> DraftUnwireAsync(Uri url, string token, string ownerRef, CancellationToken ct)
    {
        // The full lists, not the status snapshot: that leaves out tabs whose address it can't match, and one of them
        // may be this wiring's after someone edited it.
        var steps = new JsonArray();
        var lines = new List<string>();
        foreach (var (path, op, what, label) in new[]
        {
            // First, so a refusal of its delete leaves the tab in place for the same plan.
            (HomePortClient.GateAppsPath, "gate.app.delete", "gate app", "host"),
            (HomePortClient.TabsPath, "tab.delete", "tab", "name"),
        })
        {
            var answer = await SendAsync(HttpMethod.Get, url, token, path, null, ct);
            if (Items(answer.Json) is not { } items)
            {
                return new(null, answer.Json is null ? Refusal(answer) : "Rigging couldn't read HomePort's gate apps and tabs.");
            }

            foreach (var item in items.Where(i => Text(i, "ownerRef") == ownerRef))
            {
                if (Number(item, "id") is not { } id)
                {
                    return new(null, "Rigging couldn't read HomePort's gate apps and tabs.");
                }

                steps.Add((JsonNode)new JsonObject { ["op"] = op, ["id"] = id });
                lines.Add($"Delete {what} {Text(item, label)}");
            }
        }

        if (steps.Count == 0)
        {
            return new(null);
        }

        var clientRef = NewRef("unwire");
        var body = new JsonObject { ["clientRef"] = clientRef, ["note"] = "Rigging: unrig", ["steps"] = steps };
        return new(new PlanDraft(clientRef, body, lines));
    }

    public async Task<Sent> SendPlanAsync(Uri url, string token, PlanDraft draft, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(draft);
        var answer = await SendAsync(HttpMethod.Post, url, token, PlansPath, draft.Body, ct);
        if (answer.Json is { } json && Read(url, draft.ClientRef, json) is { } plan)
        {
            return new(plan);
        }

        // A refusal means nothing was made; no answer, a server error or an unreadable one might have.
        return (int?)answer.Status is >= 300 and < 500
            ? new(null, Refusal(answer, draft))
            : new(new PlanRef(draft.ClientRef), answer.Problem ?? "HomePort's answer was lost. Rigging will look for the plan.");
    }

    /// <summary>
    /// Applies a draft with HomePort's direct writes, as far as HomePort lets the token: with <c>config:apply</c> and
    /// <c>admin:high</c>, or with "Apply without approval" turned on for it. At the first step refused for scope or risk,
    /// or that HomePort has no route for, the steps left go back as a draft for a plan a person approves. An unrig whose
    /// tab delete would be refused goes back whole, so its gate app isn't deleted ahead of the approval.
    /// </summary>
    public async Task<Applied> ApplyAsync(Uri url, string token, PlanDraft draft, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(draft);
        var steps = (draft.Body["steps"] as JsonArray ?? []).Select(s => s!.AsObject()).ToList();
        if (await HeldForApprovalAsync(url, token, draft, steps, ct) is { } held)
        {
            return held;
        }

        for (var i = 0; i < steps.Count; i++)
        {
            var answer = await ApplyStepAsync(url, token, steps[i], $"{draft.ClientRef}-{i + 1}", ct);
            if (answer.Problem is null && answer.Code is null && answer.Status is null or HttpStatusCode.OK or HttpStatusCode.Created
                or HttpStatusCode.NoContent)
            {
                continue;
            }

            if (NeedsApproval(answer) || answer.Status is HttpStatusCode.NotFound)
            {
                var body = draft.Body.DeepClone().AsObject();
                body["steps"] = new JsonArray([.. steps.Skip(i).Select(s => s.DeepClone())]);
                return new(i, draft with { Body = body });
            }

            // As for plans: only a 3xx or 4xx says nothing was made.
            var definite = (int?)answer.Status is >= 300 and < 500 && answer.Code?.StartsWith("idempotency", StringComparison.Ordinal) != true;
            return new(i, null, Refusal(answer, draft), definite);
        }

        return new(steps.Count, null);
    }

    private static bool NeedsApproval(Answer answer) =>
        answer.Status is HttpStatusCode.Forbidden && answer.Code is "auth.scope" or "auth.high-risk" or "owner.not-yours";

    /// <summary>
    /// Asked before an unrig writes anything, as the gate app's delete goes first: would HomePort then refuse a tab's?
    /// Null to go on, which a draft that doesn't delete both always does.
    /// </summary>
    private async Task<Applied?> HeldForApprovalAsync(
        Uri url, string token, PlanDraft draft, List<JsonObject> steps, CancellationToken ct)
    {
        var tabs = steps.Where(s => (string?)s["op"] == "tab.delete").ToList();
        if (tabs.Count == 0 || !steps.Any(s => (string?)s["op"] == "gate.app.delete"))
        {
            return null;
        }

        // Whether this token may delete tabs at all: HomePort checks that before it looks for the tab. None has id 0, and
        // the ETag matches none either, so nothing can be deleted.
        var may = await SendAsync(HttpMethod.Delete, url, token, $"{HomePortClient.TabsPath}/0", null, ct, "\"0\"");
        if (NeedsApproval(may))
        {
            return new(0, draft);
        }

        if (may.Status is not HttpStatusCode.NotFound)
        {
            return new(0, null, Refusal(may));
        }

        foreach (var tab in tabs)
        {
            var current = await SendAsync(HttpMethod.Get, url, token, $"{HomePortClient.TabsPath}/{(int?)tab["id"]}", null, ct);
            // HomePort may want a docked tab's delete approved, whatever the token's scopes.
            if (current.Json is { ValueKind: JsonValueKind.Object } found && found.TryGetProperty("docked", out var docked)
                && docked.ValueKind == JsonValueKind.True)
            {
                return new(0, draft);
            }

            if (current.Json is null && current.Status != HttpStatusCode.NotFound)
            {
                return new(0, null, Refusal(current));
            }
        }

        return null;
    }

    /// <summary>Withdraws a pending plan of Rigging's.</summary>
    public async Task<string?> CancelPlanAsync(Uri url, string token, string planId, CancellationToken ct)
    {
        var answer = await SendAsync(HttpMethod.Post, url, token, $"{PlansPath}/{Uri.EscapeDataString(planId)}/cancel", [], ct);
        return answer.Status is HttpStatusCode.OK or HttpStatusCode.NoContent ? null : Refusal(answer);
    }

    private async Task<Answer> ApplyStepAsync(
        Uri url, string token, JsonObject step, string idempotencyKey, CancellationToken ct)
    {
        var op = (string?)step["op"];
        var body = step["body"]?.DeepClone().AsObject();
        switch (op)
        {
            case "gate.import":
                return await SendAsync(HttpMethod.Post, url, token, "api/admin/v1/gate/import?preview=false", body, ct,
                    idempotencyKey: idempotencyKey);
            case "category.create":
                return await SendAsync(HttpMethod.Post, url, token, HomePortClient.CategoriesPath, body, ct,
                    idempotencyKey: idempotencyKey);
            case "tab.create":
                if ((string?)step["category"] is { } category)
                {
                    var list = await SendAsync(HttpMethod.Get, url, token, HomePortClient.CategoriesPath, null, ct);
                    var id = (Items(list.Json) ?? [])
                        .FirstOrDefault(c => string.Equals(Text(c, "name"), category, StringComparison.OrdinalIgnoreCase));
                    if (id.ValueKind != JsonValueKind.Object || Number(id, "categoryId") is not { } categoryId)
                    {
                        return list.Json is null
                            ? list with { Status = HttpStatusCode.FailedDependency }
                            : new(Status: HttpStatusCode.UnprocessableEntity, Problem: $"HomePort has no category called {category}.");
                    }

                    body!["categoryId"] = categoryId;
                }

                return await SendAsync(HttpMethod.Post, url, token, HomePortClient.TabsPath, body, ct,
                    idempotencyKey: idempotencyKey);
            case "tab.delete" or "gate.app.delete":
                var path = $"{(op == "tab.delete" ? HomePortClient.TabsPath : HomePortClient.GateAppsPath)}/{(int?)step["id"]}";
                var current = await SendAsync(HttpMethod.Get, url, token, path, null, ct);
                if (current.Status == HttpStatusCode.NotFound)
                {
                    return new(Status: HttpStatusCode.NoContent);
                }

                return current.Json is null ? current : await SendAsync(HttpMethod.Delete, url, token, path, null, ct, current.ETag);
            default:
                return new(Status: HttpStatusCode.Forbidden, Code: "auth.scope");
        }
    }

    public async Task<Polled> PollAsync(Uri url, string token, PlanRef plan, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (plan.Direct)
        {
            return new(plan, "applied");
        }

        var path = plan.PlanId is { } id ? $"{PlansPath}/{id}" : $"{PlansPath}?clientRef={Uri.EscapeDataString(plan.ClientRef)}";
        var answer = await SendAsync(HttpMethod.Get, url, token, path, null, ct);
        if (answer.Status == HttpStatusCode.NotFound && plan.PlanId is not null)
        {
            return new(plan, "missing");
        }

        if (answer.Json is not { } json)
        {
            return new(plan, null, Refusal(answer));
        }

        if (plan.PlanId is null && Items(json) is { } items)
        {
            if (items.Length == 0)
            {
                return new(plan, "missing");
            }

            json = items[0];
        }

        return Read(url, plan.ClientRef, json) is { } found && Text(json, "status") is { } status
            ? new(found, status)
            : new(plan, null, "HomePort's answer about the plan couldn't be read.");
    }

    private static PlanRef? Read(Uri url, string clientRef, JsonElement plan)
    {
        if (Text(plan, "id") is not { } id || !PlanIdShape().IsMatch(id))
        {
            return null;
        }

        // Only ever a web link: a relative one is HomePort's own, and anything else falls back to the approval page.
        var root = new Uri(url.GetLeftPart(UriPartial.Path).TrimEnd('/') + "/");
        var link = Text(plan, "approvalUrl") is { } text && Uri.TryCreate(root, text, out var given)
            && (given.Scheme == Uri.UriSchemeHttp || given.Scheme == Uri.UriSchemeHttps)
                ? given
                : new Uri(root, $"admin/plans/{id}");
        return new PlanRef(clientRef, id, link.AbsoluteUri);
    }

    internal static string Refusal(Answer answer, PlanDraft? draft = null)
    {
        if (answer.Problem is { } problem)
        {
            return problem;
        }

        var step = answer.Step is { } n && draft?.Body["steps"] is JsonArray steps && n >= 1 && n <= steps.Count
            ? $" at step {n} ({steps[n - 1]!["op"]})"
            : "";
        return answer.Code switch
        {
            "auth.scope" => ScopesProblem,
            "auth.required" or "auth.token-refused" => "HomePort refused the token. Replace it in Settings.",
            "plan.owner-ref-needs-owner" => "The HomePort token must be a service token owned by rigging.",
            "owner.not-yours" => $"HomePort refused the plan{step}: that item isn't Rigging's.",
            // With or without a code: an older HomePort, or a proxy in front of it, sends a plain 404.
            _ when answer.Status == System.Net.HttpStatusCode.NotFound =>
                $"HomePort couldn't find what Rigging asked for{step}. It may have been removed in HomePort already, or this HomePort is older than Rigging needs.",
            { } code => $"HomePort refused the request{step} (HTTP {(int?)answer.Status}, {code}).",
            null => $"HomePort answered HTTP {(int?)answer.Status}{step}.",
        };
    }

    private async Task<Answer> SendAsync(
        HttpMethod method, Uri url, string token, string path, JsonObject? body, CancellationToken ct, string? ifMatch = null,
        string? idempotencyKey = null)
    {
        // Nothing is sent, so for a plan this counts as a refusal.
        if (HomePortClient.CheckSettings(url, token) is { } settingsProblem)
        {
            return new(Status: HttpStatusCode.BadRequest, Problem: settingsProblem);
        }

        try
        {
            using var request = new HttpRequestMessage(method, new Uri($"{url.GetLeftPart(UriPartial.Path).TrimEnd('/')}/{path}"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            if (ifMatch is not null)
            {
                request.Headers.TryAddWithoutValidation("If-Match", ifMatch);
            }

            if (idempotencyKey is not null)
            {
                request.Headers.TryAddWithoutValidation("Idempotency-Key", idempotencyKey);
            }

            if (body is not null)
            {
                request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
            }

            using var response = await http.SendAsync(request, ct);
            JsonElement? json = null;
            try
            {
                if (response.StatusCode != HttpStatusCode.NoContent)
                {
                    using var document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
                    json = document.RootElement.Clone();
                }
            }
            catch (JsonException)
            {
                // Without JSON the status says what happened.
            }

            if (response.IsSuccessStatusCode)
            {
                return new(json, response.StatusCode,
                    Problem: json is null && response.StatusCode != HttpStatusCode.NoContent ? "HomePort's answer wasn't JSON." : null,
                    ETag: response.Headers.ETag?.ToString());
            }

            // Only the stable code and step number are used, never HomePort's words.
            var code = json is { } error && Text(error, "code") is { Length: <= 64 } c && CodeShape().IsMatch(c) ? c : null;
            return new(Status: response.StatusCode, Code: code, Step: json is { } e ? Number(e, "step") : null);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(Problem: "HomePort didn't answer in time.");
        }
        catch (Exception e) when (e is HttpRequestException or IOException)
        {
            return new(Problem: "Couldn't reach HomePort.");
        }
    }

    private static string NewRef(string kind) => $"rigging-{kind}-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}";

    /// <summary>A list answer's items; null when it isn't one, which is not the same as an empty list.</summary>
    private static JsonElement[]? Items(JsonElement? json) =>
        json is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty("items", out var items) && items.ValueKind == JsonValueKind.Array
            ? [.. items.EnumerateArray()]
            : null;

    private static string? Text(JsonElement item, string name) =>
        item.ValueKind == JsonValueKind.Object && item.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString()
            : null;

    private static int? Number(JsonElement item, string name) =>
        item.ValueKind == JsonValueKind.Object && item.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number
            && v.TryGetInt32(out var i) ? i : null;

    [GeneratedRegex(@"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")]
    private static partial Regex HostShape();

    [GeneratedRegex("^pl_[A-Za-z0-9_-]{1,64}$")]
    private static partial Regex PlanIdShape();

    [GeneratedRegex("^[a-z][a-z0-9.-]*$")]
    private static partial Regex CodeShape();

    internal readonly record struct Answer(
        JsonElement? Json = null, HttpStatusCode? Status = null, string? Code = null, int? Step = null, string? Problem = null,
        string? ETag = null);
}
