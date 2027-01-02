using System.Net;
using System.Reflection;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using Rigging.Contracts;
using Rigging.Web.Agents;
using Rigging.Web.Api;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Framing;
using Rigging.Web.Hosting;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.UiPages;

/// <summary>Dock protocol §12.2: framed sensitive submits (Framing/FramedSubmits.cs, wwwroot/js/framed-guard.js).</summary>
public sealed partial class FramedSubmitTests(RiggingFactory factory) : IClassFixture<RiggingFactory>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static FramedSubmits Page(Clock? clock = null) => new(new SnackbarService(new Nowhere(), TimeProvider.System), clock ?? new Clock()) { Sees = true };

    private sealed class Nowhere : Microsoft.AspNetCore.Components.NavigationManager
    {
        public Nowhere() => Initialize("http://localhost/", "http://localhost/");
    }

    [Fact]
    public void Without_a_report_a_framed_page_does_nothing()
    {
        Assert.False(Page().Take("apps.delete"));
    }

    [Fact]
    public void A_report_counts_once_for_the_action_it_named_and_only_briefly()
    {
        var clock = new Clock();
        var page = Page(clock);

        page.Report("apps.delete", GuardPass.Seen);
        Assert.False(page.Take("apps.create"));
        Assert.False(page.Take("apps.delete"));

        page.Report("apps.delete", GuardPass.Seen);
        Assert.True(page.Take("apps.delete"));
        Assert.False(page.Take("apps.delete"));

        page.Report("apps.delete", GuardPass.Seen);
        clock.Now += TimeSpan.FromSeconds(10);
        Assert.False(page.Take("apps.delete"));
    }

    [Fact]
    public void Where_covering_cannot_be_seen_a_report_needs_the_new_code_first()
    {
        var page = Page();
        page.Report("apps.delete", GuardPass.Confirmed);
        Assert.False(page.Take("apps.delete"));

        page.ConfirmedAnew("apps.create");
        page.Report("apps.delete", GuardPass.Confirmed);
        Assert.False(page.Take("apps.delete"));

        page.ConfirmedAnew("apps.delete");
        page.Report("apps.delete", GuardPass.Confirmed);
        Assert.True(page.Take("apps.delete"));

        // Once: the next submit asks again.
        page.Report("apps.delete", GuardPass.Confirmed);
        Assert.False(page.Take("apps.delete"));
    }

    /// <summary>
    /// A browser that can't report what covers the frame: nothing counts but a factor given for that one submit. A confirm
    /// from a moment ago, however fresh, doesn't.
    /// </summary>
    [Fact]
    public void Without_sight_an_earlier_confirm_does_not_count()
    {
        var page = Page();
        page.Sees = false;
        page.Report("apps.delete", GuardPass.Seen);
        Assert.False(page.Take("apps.delete"));

        // StepUp's own memory of a recent confirm plays no part: only a factor given for this ask counts, and it's
        // used up by one submit (A_report_...).
        page.ConfirmedAnew("apps.create");
        page.Report("apps.delete", GuardPass.Confirmed);
        Assert.False(page.Take("apps.delete"));

        page.ConfirmedAnew("apps.delete");
        page.Report("apps.delete", GuardPass.Confirmed);
        Assert.True(page.Take("apps.delete"));
    }

    [Fact]
    public void A_service_refuses_a_live_page_unless_a_passed_click_is_behind_it()
    {
        // No live page (the API, the command line, background work): nothing to check.
        FramedSubmit.Demand();

        var page = Page();
        FramedSubmit.Enter(page);
        try
        {
            Assert.Throws<FramedSubmitRefusedException>(FramedSubmit.Demand);
            page.Report("apps.delete", GuardPass.Seen);
            // Reported but not taken by the handler, as when a button nobody guarded calls a service.
            Assert.Throws<FramedSubmitRefusedException>(FramedSubmit.Demand);
            Assert.True(page.Take("apps.delete"));
            FramedSubmit.Demand();

            FramedSubmit.Enter(page);
            Assert.Throws<FramedSubmitRefusedException>(FramedSubmit.Demand);
            page.Report("step-up", GuardPass.WithCode);
            Assert.True(page.Take("step-up"));
            // Nothing until the code that came with the click is right.
            Assert.Throws<FramedSubmitRefusedException>(FramedSubmit.Demand);
            FramedSubmit.CodeConfirmed();
            FramedSubmit.Demand();

            FramedSubmit.Enter(page);
            page.TopLevel = true;
            FramedSubmit.Demand();
        }
        finally
        {
            FramedSubmit.Leave();
        }
    }

    [Theory]
    [InlineData(AgentOps.DnsDelete)]
    [InlineData(AgentOps.RouterForwardSave)]
    [InlineData(AgentOps.StoreRecovery)]
    [InlineData(AgentOps.ConnectionsSave)]
    public async Task Agent_changes_from_a_live_page_need_the_passed_click(string op)
    {
        var agents = factory.Services.GetRequiredService<AgentConnections>();
        FramedSubmit.Enter(Page());
        try
        {
            await Assert.ThrowsAsync<FramedSubmitRefusedException>(() => agents.CallAsync<object>("nobody", op, null, Ct));
            // Reading, and asking for a plan, go on (to find there's no such agent).
            await Assert.ThrowsAsync<AgentCallException>(() => agents.CallAsync<object>("nobody", AgentOps.DnsList, null, Ct));
            await Assert.ThrowsAsync<AgentCallException>(() => agents.CallAsync<object>("nobody", AgentOps.StackRemove, new StackArgs("web"), Ct));
            await Assert.ThrowsAsync<FramedSubmitRefusedException>(() => agents.CallAsync<object>("nobody", AgentOps.StackRemove, new StackArgs("web", "0"), Ct));
        }
        finally
        {
            FramedSubmit.Leave();
        }
    }

    [Fact]
    public async Task A_saved_change_from_a_live_page_needs_the_passed_click()
    {
        var (admin, _) = await CreateAdminAsync(factory, "framedtokens");
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        FramedSubmit.Enter(Page());
        try
        {
            await Assert.ThrowsAsync<FramedSubmitRefusedException>(() =>
                ApiTokens.CreateAsync(db, admin.Id, "admin framedtokens", null, "script", 30, null, TimeProvider.System, Ct));
            await Assert.ThrowsAsync<FramedSubmitRefusedException>(() => ApiTokens.RevokeAsync(db, 1, "admin framedtokens", null, TimeProvider.System, Ct));
        }
        finally
        {
            FramedSubmit.Leave();
        }

        Assert.Empty(await ApiTokens.ListAsync(db, Ct));
    }

    [Theory]
    [InlineData("iframe")]
    [InlineData("frame")]
    [InlineData(null)]
    public async Task A_framed_form_post_needs_the_guards_token_and_it_counts_once(string? destination)
    {
        var (admin, _) = await CreateAdminAsync(factory, "framed" + (destination ?? "unknown"));
        var session = await AddSessionAsync(factory, admin.Id);
        var tokens = factory.Services.GetRequiredService<FramedPostTokens>();
        var good = tokens.Issue("signout");
        using var client = Client(factory, cookies: false);

        foreach (var bad in new[] { null, "1", tokens.Issue("something-else") })
        {
            using var refused = await SignOutAsync(client, admin, session, destination, bad);
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        }

        using var stillIn = await GetWithSessionAsync(client, "/apps", session);
        Assert.Equal(HttpStatusCode.OK, stillIn.StatusCode);
        using var passed = await SignOutAsync(client, admin, session, destination, good);
        Assert.Equal(HttpStatusCode.Redirect, passed.StatusCode);

        var again = await AddSessionAsync(factory, admin.Id);
        using var replayed = await SignOutAsync(client, admin, again, destination, good);
        Assert.Equal(HttpStatusCode.BadRequest, replayed.StatusCode);
    }

    [Theory]
    [InlineData("iframe", HttpStatusCode.BadRequest)]
    [InlineData("frame", HttpStatusCode.BadRequest)]
    [InlineData("document", HttpStatusCode.Redirect)]
    public async Task Ending_every_session_is_never_taken_from_a_frame(string destination, HttpStatusCode expected)
    {
        var (admin, _) = await CreateAdminAsync(factory, "everywhere-" + destination);
        var session = await AddSessionAsync(factory, admin.Id);
        using var client = Client(factory, cookies: false);
        var token = factory.Services.GetRequiredService<FramedPostTokens>().Issue("signout");

        using var response = await SignOutAsync(client, admin, session, destination, token, SignInPaths.SignOutEverywhere);

        Assert.Equal(expected, response.StatusCode);
    }

    private async Task<HttpResponseMessage> SignOutAsync(
        HttpClient client, Admin admin, string session, string? destination, string? guard, string path = SignInPaths.SignOut)
    {
        var antiforgery = factory.Services.GetRequiredService<Microsoft.AspNetCore.Antiforgery.IAntiforgery>();
        var cookie = factory.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<Microsoft.AspNetCore.Antiforgery.AntiforgeryOptions>>()
            .Value.Cookie.Name;
        var http = new Microsoft.AspNetCore.Http.DefaultHttpContext
        {
            RequestServices = factory.Services,
            User = AdminClaims.Principal(admin.Id, admin.UserName, AdminSessions.HashToken(session), AdminSessionHandler.SchemeName),
        };
        var set = antiforgery.GetAndStoreTokens(http);
        var fields = new Dictionary<string, string> { [set.FormFieldName] = set.RequestToken! };
        if (guard is not null)
        {
            fields[FramedPostTokens.Field] = guard;
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new FormUrlEncodedContent(fields) };
        request.Headers.Add("Cookie", $"__Host-rigging={session}; {cookie}={set.CookieToken}");
        if (destination is not null)
        {
            request.Headers.Add("Sec-Fetch-Dest", destination);
        }

        return await client.SendAsync(request, Ct);
    }

    // Bindings that submit nothing sensitive: they look, choose, type, move around, or save how things are shown. A new
    // one belongs here only if a steered click on it could change nothing that matters; otherwise guard it.
    private static readonly Dictionary<string, string[]> Safe = new()
    {
        ["MainLayout.razor"] = ["() => ChooseThemeAsync(ThemeChoice.Dark)", "() => ChooseThemeAsync(ThemeChoice.Light)", "() => ChooseThemeAsync(ThemeChoice.System)", "@context.ToggleAsync", "ToggleDrawer"],
        ["ComposePage.razor"] = ["CheckAsync", "UploadComposeAsync", "UploadEnvAsync", "v => Changed(() => _env = v)", "v => Changed(() => _hostId = v)", "v => Changed(() => _project = v)", "v => Changed(() => _yaml = v)"],
        ["DirectoryPage.razor"] = ["SelectHostAsync"],
        ["LibraryPage.razor"] = ["SelectHostAsync"],
        ["AppDetail.razor"] = ["CheckAgainAsync", "CheckBackupsAsync", "CheckImagesAsync", "RefreshAsync"],
        ["Apps.razor"] = ["ClearFilters", "RefreshAsync"],
        ["Containers.razor"] = ["() => Toggle(key)", "CheckAgainAsync"],
        ["DnsZonePage.razor"] = ["() => StartEdit(record)", "() => StartNew(name)", "CancelEdit", "LoadAsync"],
        // Showing a quieted item again hides nothing.
        ["Home.razor"] = ["() => ShowAgainAsync(row)", "CheckAgainAsync"],
        // How long before a host counts as offline, and how often agents report.
        ["HostFirewallPanel.razor"] = ["LoadAsync"],
        ["Hosts.razor"] = ["() => CopyAsync(command)", "@(() => SaveOfflineAsync(reset: false))", "@(() => SaveOfflineAsync(reset: true))", "@(() => SaveTimingAsync(reset: false))", "@(() => SaveTimingAsync(reset: true))", "StartAdding", "StopAdding"],
        ["ReverseProxy.razor"] = ["() => Add()", "() => Edit(item)", "() => _form = null", "LoadAsync"],
        // Never framed (SecurityHeaders.TopLevelOnlyPaths), and its changes are checked in HostingSettings.
        ["SettingsAddress.razor"] = ["() => AddAncestorAsync(_ancestor)", "() => AddAncestorAsync(suggestion)", "() => AddProxyAsync(_proxy)", "() => remove(entry.Value)", "AddressTyped", "SaveAddressAsync", "SaveAgentsAsync", "UndoAddressAsync", "on => SetFullAppAsync(entry.Value, on)"],
        ["SettingsAlerts.razor"] = ["on => Choose(admin.Id, on)", "TestAsync"],
        ["SettingsBackups.razor"] = ["BackUpNowAsync"],
        ["SettingsDns.razor"] = ["ReloadAsync"],
        // Reads the host's containers and VPN status again.
        ["VpnPage.razor"] = ["() => CheckNowAsync(host.HostId)"],
        // Dates a person types in for things Rigging can't read.
        ["SettingsExpiring.razor"] = ["() => ClearAsync(item)", "() => Edit(item)", "() => SaveAsync(item)", "() => _editing = null", "CheckAsync"],
        ["TestButton.razor"] = ["() => OnTest.InvokeAsync(Channel)"],
        // Reads the app's CPU and memory again.
        ["AppUsagePanel.razor"] = ["AskAsync"],
        // Measures what Docker uses on disk again.
        ["HostDiskPanel.razor"] = ["MeasureAsync"],
        // Reads what the agent says about its host again, after the disk figures changed.
        ["HostDetail.razor"] = ["ReadFactsAsync"],
        ["AdoptAllPanel.razor"] = ["PickAsync"],
        ["AgentAlertsPanel.razor"] = ["PickAsync"],
        // The page's RemoveAsync asks first.
        ["CaddyPanel.razor"] = ["() => OnRemove.InvokeAsync(edge)"],
        ["CopyBox.razor"] = ["CopyAsync"],
        // The code is already made; this only closes it.
        ["EnrollmentCodeDialog.razor"] = ["@(() => Dialog.Close())"],
        // Asks the server whether the sign-in window confirmed; Cancel closes.
        ["ConfirmItsYouDialog.razor"] = ["() => Dialog.Cancel()", "Check"],
        // Picks on the screen only; Save is the submit.
        ["ConfirmPolicyCard.razor"] = ["choice => _choices[group.Group] = choice"],
        ["HostControlPanel.razor"] = ["PickAsync", "LoadAsync"],
        ["UnsavedChangesBar.razor"] = ["OnDiscard"],
        // Asking for a plan changes nothing; the plan's own button is the submit.
        ["StackAdoptPanel.razor"] = ["() => _plan = null", "() => PlanAsync(AgentOps.StackAdopt)", "() => PlanAsync(AgentOps.StackRelease)", "() => PlanAsync(AgentOps.StackRemove)", "() => PlanAsync(AgentOps.StackRestart)", "() => PlanAsync(AgentOps.StackStart)", "() => PlanAsync(AgentOps.StackStop)"],
        ["AzureSignInPanel.razor"] = ["CancelAsync", "StartAsync", "on => Choose(zone.Line, on)"],
        ["ConnectionsPanel.razor"] = ["() => Add(type)", "() => Edit(connection)", "() => TestAsync(connection)", "Cancel", "HostChanged", "TestEditAsync", "v => edit.Set(field.Key, v)"],
        ["DockedCard.razor"] = ["KeepSideMenuAsync"],
        ["DuckDnsSetupPanel.razor"] = ["StartOver"],
        ["AccountPage.razor"] = ["() => SetPictureAsync(null)", "@context.OpenFilePickerAsync", "SaveNameAsync", "UploadAsync"],
        ["LdapPage.razor"] = ["() => _groups.Add(new())", "() => _groups.Remove(row)", "@context.OpenFilePickerAsync", "TestAsync", "TestSignInAsync"],
        ["LocalAccountsPage.razor"] = ["TestAsync"],
        ["SignInPagePage.razor"] = ["@context.OpenFilePickerAsync", "ReadAsync"],
        ["SignInProviderPage.razor"] = ["() => _groups.Add(new())", "() => _groups.Remove(row)", "TestAsync"],
        ["SignInSettingsPage.razor"] = ["PickPreset"],
        ["ApiTokensSection.razor"] = ["() => _created = null", "CopyCreatedAsync"],
        ["NetworkPage.razor"] = ["() => StartEdit(item)", "ClearForm", "ReloadAsync", "SelectAsync"],
        ["WirePanel.razor"] = ["@(on => _dns = on)", "BackToFormAsync", "CheckAgainAsync", "ChooseService", "PortalChangedAsync"],
    };

    // Handlers handed to a part that guards the button calling them.
    private static readonly HashSet<(string File, string Kind)> GuardedInside =
    [
        ("ReverseProxy.razor", "OnSetUp"),
        ("Home.razor", "OnQuiet"),
    ];

    // These only close or put back what's on the screen, wherever they are.
    private static readonly HashSet<string> Backing = ["OnCancel", "OnDiscard", "OnBeforeInternalNavigation"];

    // Its path is never framed (SecurityHeaders.TopLevelOnlyPaths), so a change there needs no click the guard passed.
    private static readonly HashSet<string> NeverFramed = ["SettingsAddress.razor"];

    // Harmless although the code behind them can reach a change the server checks: they only ask the agent what a change
    // would do, or whether it could (AgentConnections lets exactly those through), or take the branch that hides nothing.
    private static readonly HashSet<(string File, string Method)> ReachesButDoesNot =
    [
        ("Home.razor", "ShowAgainAsync"),
        ("StackAdoptPanel.razor", "PlanAsync"),
        ("LibraryPage.razor", "SelectHostAsync"),
        ("DirectoryPage.razor", "SelectHostAsync"),
    ];

    /// <summary>
    /// Every control that can submit something, not samples (Dock A26): each click or change binding is guarded, asks a
    /// guarded question first, or is listed above as changing nothing that matters. A listed one must not lead to a change
    /// the server checks, and a question counts only when it's asked every time.
    /// </summary>
    [Fact]
    public void Every_control_is_guarded_asks_first_or_is_known_to_change_nothing_that_matters()
    {
        Assert.Contains("/settings/address", SecurityHeaders.TopLevelOnlyPaths);
        var wrong = new List<string>();
        var seen = new HashSet<(string, string)>();
        foreach (var (file, text) in Pages())
        {
            var regions = Region().Matches(text).Select(m => m.Groups[1].Value).ToHashSet();
            foreach (var (kind, handler) in Bindings(text))
            {
                if (Guarded().Match(handler) is { Success: true } guarded)
                {
                    if (!regions.Contains(guarded.Groups[1].Value))
                    {
                        wrong.Add($"{file}: '{guarded.Groups[1].Value}' has no element with data-rg-submit around it");
                    }

                    continue;
                }

                // The save bar and the step-up prompt guard their own buttons.
                if (kind is "OnSave" or "OnConfirm" || GuardedInside.Contains((file, kind)) || Asks(file, text, handler))
                {
                    continue;
                }

                var listed = Safe.GetValueOrDefault(file)?.Contains(handler) == true;
                if (listed || Backing.Contains(kind))
                {
                    if (listed)
                    {
                        seen.Add((file, handler));
                    }

                    foreach (var (name, path) in NeverFramed.Contains(file) ? [] : Changes(file, handler))
                    {
                        if (!ReachesButDoesNot.Contains((file, name)))
                        {
                            wrong.Add($"{file}: \"{handler}\" is listed as harmless, but {path}");
                        }
                    }

                    continue;
                }

                wrong.Add($"{file}: {kind}=\"{handler}\" isn't guarded");
            }

            // A region holds a control and the words for it: a control that is its own region shows the guard no words.
            foreach (Match own in ControlAsRegion().Matches(text))
            {
                wrong.Add($"{file}: <{own.Groups[1].Value}> is its own data-rg-submit region");
            }

            // Plain HTML posts: in a region, with the token the guard fills in.
            foreach (Match form in Form().Matches(text))
            {
                if (!form.Value.Contains("data-rg-token", StringComparison.Ordinal) || (regions.Count == 0))
                {
                    wrong.Add($"{file}: a form post without the guard");
                }
            }
        }

        wrong.AddRange(Safe.SelectMany(f => f.Value.Select(h => (File: f.Key, Handler: h))).Where(x => !seen.Contains((x.File, x.Handler)))
            .Select(x => $"{x.File}: \"{x.Handler}\" is listed but gone"));
        Assert.True(wrong.Count == 0, string.Join('\n', wrong));
    }

    // A handler that asks a ConfirmDialogs question every time it runs, whose answer is then the guarded submit.
    private static bool Asks(string file, string text, string handler)
    {
        var name = Method().Matches(handler).Select(m => m.Groups[1].Value).FirstOrDefault(n => n.EndsWith("Async", StringComparison.Ordinal));
        if (name is null)
        {
            return false;
        }

        // The app pages ask for everything but Start, which has its own guarded button: fine for a button that names
        // another action. Their ActAsync may only hold a busy flag around ActOnceAsync.
        if (file is "AppDetail.razor" or "Containers.razor" && name == "ActAsync" &&
            OtherThanStart().IsMatch(handler) && text.Contains("if (action != AppAction.Start)", StringComparison.Ordinal))
        {
            return true;
        }

        // The users page asks for the two commands that sign someone out; a button that names one of them is asked about.
        if (file == "UsersPage.razor" && name == "ChangeAsync" && (handler.Contains(", Disable)") || handler.Contains(", ResetTotp)")) &&
            text.Contains("if (command is Disable or ResetTotp &&", StringComparison.Ordinal))
        {
            return true;
        }

        var start = Regex.Match(text, $@"\n    (private|public)[^\n]*\b{name}\([^\n]*");
        if (!start.Success)
        {
            return false;
        }

        var end = text.IndexOf("\n    }", start.Index + start.Length, StringComparison.Ordinal);
        return AsksEveryTime(text[start.Index..(end < 0 ? text.Length : end)]);
    }

    /// <summary>
    /// Whether the method's question is one it can't get past: not inside an <c>if</c> or a <c>switch</c>, and not behind a
    /// condition in its own statement.
    /// </summary>
    private static bool AsksEveryTime(string method)
    {
        var lines = method.Split('\n');
        var blocks = new Stack<string>();
        for (var at = 0; at < lines.Length; at++)
        {
            var line = lines[at].Trim();
            if (line == "{")
            {
                blocks.Push(at > 0 ? lines[at - 1].Trim() : string.Empty);
            }
            else if (line.StartsWith('}') && blocks.Count > 0)
            {
                blocks.Pop();
            }

            var question = Question().Match(line);
            if (!question.Success)
            {
                continue;
            }

            var first = at;
            while (first > 0 && lines[first - 1].Trim() is var above && above.Length > 0 && !above.EndsWith(';') && above is not ("{" or "}"))
            {
                first--;
            }

            var before = string.Join(' ', lines[first..at].Select(l => l.Trim())) + " " + line[..question.Index];
            // The method's own block, and any try around the question, are all it may sit in.
            // "Busy, or they said no: stop" is fine; anything else before it in the statement can skip the question.
            var skips = before.Contains("&&", StringComparison.Ordinal) || before.Contains('?') ||
                (before.Contains("||", StringComparison.Ordinal) && !before.TrimEnd().EndsWith('!'));
            return blocks.Reverse().Skip(1).All(header => header == "try") && !skips;
        }

        return false;
    }

    // The changes the server checks that a binding's handler can lead to, by the methods it names.
    private static IEnumerable<(string Method, string Path)> Changes(string file, string handler)
    {
        var type = typeof(FramedSubmits).Assembly.GetTypes().Single(t =>
            t.Name == Path.GetFileNameWithoutExtension(file) && typeof(ComponentBase).IsAssignableFrom(t));
        var named = Word().Matches(handler).Select(m => m.Value).ToHashSet(StringComparer.Ordinal);
        foreach (var method in type.GetMethods(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic |
            BindingFlags.DeclaredOnly).Where(m => named.Contains(m.Name)))
        {
            if (FramedReach.Path(method) is { } path)
            {
                yield return (method.Name, path);
            }
        }
    }

    [Theory]
    [InlineData("        if (!await Confirm.AskAsync(\"Delete it?\", \"Gone.\", \"Delete\", \"Cancel\"))\n        {\n            return;\n        }", true)]
    [InlineData("        try\n        {\n            var yes = await Confirm.AskAsync(\"Delete it?\", \"Gone.\", \"Delete\", \"Cancel\");\n        }", true)]
    [InlineData("        if (_used && !await Confirm.AskAsync(\n                \"Replace it?\", \"Used at once.\", \"Replace\", \"Cancel\"))\n        {\n            return;\n        }", false)]
    [InlineData("        if (_used)\n        {\n            await Confirm.AskAsync(\"Replace it?\", \"Used at once.\", \"Replace\", \"Cancel\");\n        }", false)]
    [InlineData("        if (_busy || !await Confirm.AskAsync(\"Delete it?\", \"Gone.\", \"Delete\", \"Cancel\"))\n        {\n            return;\n        }", true)]
    [InlineData("        var yes = !_used || await Confirm.AskAsync(\"Replace it?\", \"Used at once.\", \"Replace\", \"Cancel\");", false)]
    [InlineData("        await SaveAsync();", false)]
    public void A_question_counts_only_when_it_is_asked_every_time(string body, bool expected) =>
        Assert.Equal(expected, AsksEveryTime("\n    private async Task RunAsync()\n    {\n" + body + "\n"));

    private static IEnumerable<(string File, string Text)> Pages()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Rigging.slnx")))
        {
            root = root.Parent;
        }

        Assert.NotNull(root);
        var web = Path.Combine(root.FullName, "src", "Rigging.Web");
        // The sign-in pages and the Dock pairing page are static and never framed (SecurityHeaders.TopLevelOnlyPaths).
        return Directory.EnumerateFiles(web, "*.razor", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}Account{Path.DirectorySeparatorChar}", StringComparison.Ordinal) &&
                !f.EndsWith("ConnectDock.razor", StringComparison.Ordinal))
            .Select(f => (Path.GetFileName(f), File.ReadAllText(f).Replace("\r\n", "\n", StringComparison.Ordinal)));
    }

    private static IEnumerable<(string Kind, string Handler)> Bindings(string text)
    {
        foreach (Match match in Binding().Matches(text))
        {
            var (at, depth) = (match.Index + match.Length, 0);
            while (at < text.Length && (text[at] != '"' || depth > 0))
            {
                depth += text[at] == '(' ? 1 : text[at] == ')' ? -1 : 0;
                at++;
            }

            yield return (match.Groups[1].Value, text[(match.Index + match.Length)..at]);
        }
    }

    // Every way a page can be told to do something: component callbacks, DOM events and what runs after a bound value.
    [GeneratedRegex("(?<![\\w-])(On[A-Z]\\w*|\\w+Changed|@on\\w+|@bind(?:-\\w+)?:(?:after|set))=\"")]
    private static partial Regex Binding();

    [GeneratedRegex("Guard\\.Run(?:Async)?\\(\"([\\w.-]+)\"")]
    private static partial Regex Guarded();

    [GeneratedRegex("data-rg-submit=\"([\\w.-]+)\"")]
    private static partial Regex Region();

    [GeneratedRegex(@"\b([A-Z]\w*)\b")]
    private static partial Regex Method();

    [GeneratedRegex(@"await (Confirm\.(AskAsync|ChooseAsync)|ConfirmAsync)\(")]
    private static partial Regex Question();

    [GeneratedRegex(@"AppAction\.(Restart|Stop|Redeploy)\b")]
    private static partial Regex OtherThanStart();

    [GeneratedRegex(@"\b[A-Za-z_]\w*\b")]
    private static partial Regex Word();

    [GeneratedRegex("<(MudButton|MudIconButton|MudSwitch|MudCheckBox|MudMenuItem|MudChip|button|input|a)\\b[^<]*?data-rg-submit=")]
    private static partial Regex ControlAsRegion();

    [GeneratedRegex("<form\\b[^>]*method=\"post\".*?</form>", RegexOptions.Singleline)]
    private static partial Regex Form();
}
