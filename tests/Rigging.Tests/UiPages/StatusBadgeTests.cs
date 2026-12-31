using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Rigging.Tests.Api;
using Rigging.Web.Components.Parts;
using Rigging.Web.Status;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.UiPages;

/// <summary>One status look (cohesion item 7): HomePort's StatusBadge, ported, wherever Rigging shows a status.</summary>
public sealed class StatusBadgeTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    [Theory]
    [InlineData(Tone.Neutral, "off", "Off")]
    [InlineData(Tone.Warn, "setup", "Needs setup")]
    [InlineData(Tone.Good, "ok", "OK")]
    [InlineData(Tone.Bad, "problem", "Problem")]
    public async Task Four_states_each_with_its_own_class_and_word(Tone status, string css, string words)
    {
        var html = await RenderAsync(new() { [nameof(StatusBadge.Status)] = status });
        Assert.Equal($"<span class=\"rg-status rg-status-{css}\">{words}</span>", html);
    }

    [Fact]
    public async Task A_label_names_the_state_exactly_and_keeps_its_colour_with_detail_and_hover_text()
    {
        var html = await RenderAsync(new()
        {
            [nameof(StatusBadge.Status)] = Tone.Warn,
            [nameof(StatusBadge.Label)] = "Offline",
            [nameof(StatusBadge.Detail)] = "2 hours",
            [nameof(StatusBadge.Title)] = "<b>not markup</b>",
        });
        Assert.Equal("<span class=\"rg-status rg-status-setup\" title=\"&lt;b&gt;not markup&lt;/b&gt;\">Offline<span class=\"rg-status-detail\"> · 2 hours</span></span>", html);
    }

    [Fact]
    public async Task An_offline_host_is_amber_because_it_may_come_back()
    {
        await AddHostAsync(fixture.App, "status-offline", "offline.example.com");
        var session = await SessionAsync(fixture.App, await AddAdminAsync(fixture.App, "status-badge"));
        using var client = Client(fixture.App);

        using var page = await GetWithSessionAsync(client, "/hosts", session);
        var html = await page.Content.ReadAsStringAsync(Ct);

        // The glossary's word for a state that fixes itself, in amber (cohesion item 8).
        Assert.Matches("<span class=\"rg-status rg-status-setup\" title=\"[^\"]+\">Reconnecting</span>", html);
        Assert.DoesNotContain("rg-pill", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_host_gone_for_days_is_offline_not_reconnecting()
    {
        await AddHostAsync(fixture.App, "status-gone", "gone.example.com");
        await WithDbAsync(fixture.App, async db =>
        {
            var host = await db.Hosts.AsTracking().SingleAsync(h => h.Id == "status-gone", Ct);
            host.LastSeenAt = DateTimeOffset.UtcNow.AddDays(-3);
            await db.SaveChangesAsync(Ct);
        });
        fixture.App.Services.GetRequiredService<StatusService>().MarkStale();
        var session = await SessionAsync(fixture.App, await AddAdminAsync(fixture.App, "status-gone"));
        using var client = Client(fixture.App);

        using var page = await GetWithSessionAsync(client, "/hosts", session);
        var html = await page.Content.ReadAsStringAsync(Ct);

        // It won't fix itself any more, so it isn't "Reconnecting" (glossary D4): red, and the title says what to check.
        var card = html[html.IndexOf("gone.example.com", StringComparison.Ordinal)..];
        Assert.Matches("^[^§]*?<span class=\"rg-status rg-status-problem\" title=\"The agent was last connected [^\"]+\">Offline</span>", card);
    }

    /// <summary>No page draws a status of its own: no old pill, dot or tone classes outside the shared ones.</summary>
    [Fact]
    public void Statuses_only_come_from_the_status_badge()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Rigging.slnx")))
        {
            root = root.Parent;
        }

        Assert.NotNull(root);
        var web = Path.Combine(root.FullName, "src", "Rigging.Web");
        var offenders = Directory.EnumerateFiles(web, "*.*", SearchOption.AllDirectories)
            .Where(f => f.EndsWith(".razor", StringComparison.Ordinal) || f.EndsWith(".cs", StringComparison.Ordinal) || f.EndsWith("app.css", StringComparison.Ordinal))
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Where(f => File.ReadAllText(f) is var text && (text.Contains("<Pill", StringComparison.Ordinal) || text.Contains("rg-pill", StringComparison.Ordinal)
                || text.Contains("rg-status-dot", StringComparison.Ordinal) || text.Contains("rg-dot", StringComparison.Ordinal)))
            .Select(Path.GetFileName)
            .ToList();
        Assert.Empty(offenders);
    }

    private static async Task<string> RenderAsync(Dictionary<string, object?> parameters)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        await using var provider = services.BuildServiceProvider();
        await using var renderer = new HtmlRenderer(provider, provider.GetRequiredService<ILoggerFactory>());
        return await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<StatusBadge>(ParameterView.FromDictionary(parameters))).ToHtmlString());
    }
}
