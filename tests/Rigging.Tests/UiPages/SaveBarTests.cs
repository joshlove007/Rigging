using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.RenderTree;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using MudBlazor;
using MudBlazor.Services;
using Rigging.Web.Components.Parts;

namespace Rigging.Tests.UiPages;

/// <summary>
/// The save model ported from HomePort (cohesion item 6): <see cref="FormSnapshot"/> and <see cref="UnsavedChangesBar"/>.
/// The snapshot and leave tests are HomePort's <c>tests/HomePort.Tests/AdminFormsTests.cs</c> at ae4644a4, with
/// Rigging's own forms.
/// </summary>
public sealed partial class SaveBarTests
{
    private sealed class Group
    {
        public string? Name { get; set; }
    }

    private sealed record Form(string? Host, int Port, List<Group> Groups);

    [Fact]
    public void A_form_is_dirty_only_after_a_change_and_discard_puts_back_what_was_saved()
    {
        var snapshot = new FormSnapshot();
        var form = new Form("smtp.example.test", 587, [new Group { Name = "Rigging Admins" }]);
        Assert.False(snapshot.IsDirty(form));

        snapshot.Take(form);
        Assert.False(snapshot.IsDirty(form));

        form.Groups.Add(new Group { Name = "Domain Admins" });
        form.Groups[0].Name = "Changed";
        Assert.True(snapshot.IsDirty(form));

        var restored = snapshot.Restore<Form>();
        Assert.False(snapshot.IsDirty(restored));
        Assert.Equal(["Rigging Admins"], restored.Groups.Select(g => g.Name));
    }

    [Fact]
    public void Edits_made_while_saving_stay_unsaved()
    {
        var snapshot = new FormSnapshot();
        var live = new Form("before", 25, []);
        snapshot.Take(live);
        live = live with { Host = "submitted" };

        var submitted = FormSnapshot.Copy(live);
        live = live with { Host = "typed during the save" };
        snapshot.Take(submitted);

        Assert.True(snapshot.IsDirty(live));
        Assert.Equal("submitted", snapshot.Restore<Form>().Host);
    }

    [Fact]
    public void Loose_fields_snapshot_together_and_a_typed_password_counts_without_being_kept()
    {
        string? password = null;
        var host = "smtp.example.test";
        object Snapshot() => new { host, Password = !string.IsNullOrEmpty(password) };
        var snapshot = new FormSnapshot();
        snapshot.Take(Snapshot());

        password = "typed-but-not-saved";
        Assert.True(snapshot.IsDirty(Snapshot()));
        password = null;
        Assert.False(snapshot.IsDirty(Snapshot()));
        host = "smtp2.example.test";
        Assert.True(snapshot.IsDirty(Snapshot()));
    }

    [Fact]
    public async Task The_bar_shows_only_with_unsaved_changes()
    {
        Assert.DoesNotContain("Unsaved changes", await RenderBarAsync(false), StringComparison.Ordinal);
        var dirty = await RenderBarAsync(true);
        Assert.Contains("Unsaved changes", dirty, StringComparison.Ordinal);
        Assert.Contains("Discard", dirty, StringComparison.Ordinal);
        Assert.Contains("rg-unsaved-save", dirty, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, true)]
    [InlineData(false, true, true)]
    public async Task Leaving_asks_first_while_the_bar_or_another_part_of_the_page_has_unsaved_edits(bool dirty, bool otherUnsaved, bool asks)
    {
        var scripts = new RecordingScripts();
        var dialogs = DispatchProxy.Create<IDialogService, KeepEditingDialogs>();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddMudServices();
        services.AddSingleton(TimeProvider.System);
        services.AddScoped<Rigging.Web.Framing.FramedSubmits>();
        services.AddSingleton(dialogs);
        services.AddSingleton<NavigationManager, TestNavigation>();
        services.AddSingleton<Microsoft.JSInterop.IJSRuntime>(scripts);
        await using var provider = services.BuildServiceProvider();
        var navigation = (TestNavigation)provider.GetRequiredService<NavigationManager>();
        using var renderer = new LiveRenderer(provider);

        await renderer.RenderAsync<UnsavedChangesBar>(new Dictionary<string, object?>
        {
            [nameof(UnsavedChangesBar.Dirty)] = dirty,
            [nameof(UnsavedChangesBar.OtherUnsaved)] = otherUnsaved,
        });
        var leaves = await renderer.Dispatcher.InvokeAsync(() => navigation.TryLeaveAsync("http://localhost/settings/dns").AsTask());

        // Reload, leaving the site and closing the tab: the browser's own prompt. Links inside Rigging: the dialog.
        Assert.Equal(asks, scripts.Calls.Any(call => call.Contains("enableNavigationPrompt", StringComparison.Ordinal)));
        Assert.Equal(!asks, leaves);
    }

    /// <summary>
    /// HomePort's rule: on a page with the bar, every text and number field updates as you type, so the bar (and the
    /// leave warning) sees an edit before the field is left. Rigging's pages are read from the source tree.
    /// </summary>
    [Fact]
    public void Fields_on_pages_with_the_bar_update_as_you_type()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Rigging.slnx")))
        {
            root = root.Parent;
        }

        Assert.NotNull(root);
        var pages = Directory.EnumerateFiles(Path.Combine(root.FullName, "src", "Rigging.Web"), "*.razor", SearchOption.AllDirectories)
            .Where(f => !f.EndsWith("UnsavedChangesBar.razor", StringComparison.Ordinal))
            .Select(f => (File: f, Text: File.ReadAllText(f)))
            .Where(p => p.Text.Contains("<UnsavedChangesBar", StringComparison.Ordinal))
            .ToList();
        Assert.NotEmpty(pages);

        var missing = pages
            .SelectMany(p => Field().Matches(p.Text).Select(m => (p.File, m.Value)))
            .Where(f => !f.Value.Contains("Immediate=\"true\"", StringComparison.Ordinal))
            .Select(f => $"{Path.GetFileName(f.File)}: {f.Value[..Math.Min(80, f.Value.Length)]}")
            .ToList();
        Assert.True(missing.Count == 0, string.Join('\n', missing));
    }

    [GeneratedRegex(@"<Mud(TextField|NumericField)\b[^>]*>", RegexOptions.Singleline)]
    private static partial Regex Field();

    private static async Task<string> RenderBarAsync(bool dirty)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddMudServices();
        services.AddSingleton(TimeProvider.System);
        services.AddScoped<Rigging.Web.Framing.FramedSubmits>();
        services.AddSingleton<NavigationManager, TestNavigation>();
        services.AddSingleton<Microsoft.JSInterop.IJSRuntime, NoScripts>();
        await using var provider = services.BuildServiceProvider();
        await using var renderer = new HtmlRenderer(provider, provider.GetRequiredService<ILoggerFactory>());
        return await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var parameters = ParameterView.FromDictionary(new Dictionary<string, object?> { [nameof(UnsavedChangesBar.Dirty)] = dirty });
            return (await renderer.RenderComponentAsync<UnsavedChangesBar>(parameters)).ToHtmlString();
        });
    }

    private sealed class TestNavigation : NavigationManager
    {
        public TestNavigation() => Initialize("http://localhost/", "http://localhost/settings/sign-in/local");

        /// <summary>A link inside the app was followed: true when every navigation lock lets it go ahead.</summary>
        public ValueTask<bool> TryLeaveAsync(string uri) => NotifyLocationChangingAsync(uri, null, isNavigationIntercepted: true);

        // In a browser this tells the page script to ask before following links; here the handlers are asked directly.
        protected override void SetNavigationLockState(bool value)
        {
        }
    }

#pragma warning disable BL0016 // The fake browser itself, not a call into one.
    private sealed class RecordingScripts : Microsoft.JSInterop.IJSRuntime
    {
        public List<string> Calls { get; } = [];

        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, object?[]? args) => Record<TValue>(identifier);

        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, CancellationToken cancellationToken, object?[]? args) => Record<TValue>(identifier);

        private ValueTask<TValue> Record<TValue>(string identifier)
        {
            Calls.Add(identifier);
            return ValueTask.FromResult(default(TValue)!);
        }
    }
#pragma warning restore BL0016

    /// <summary>Dialogs where the person always picks "Keep editing" (the message box's cancel).</summary>
    public class KeepEditingDialogs : DispatchProxy
    {
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) =>
            targetMethod?.Name == nameof(IDialogService.ShowMessageBoxAsync) ? Task.FromResult<bool?>(null) : null;
    }

#pragma warning disable BL0006 // A renderer of its own, so after-render work (the navigation lock) runs as in a browser.
    private sealed class LiveRenderer(IServiceProvider services) : Renderer(services, NullLoggerFactory.Instance)
    {
        public override Dispatcher Dispatcher { get; } = Dispatcher.CreateDefault();

        public Task RenderAsync<TComponent>(Dictionary<string, object?> parameters)
            where TComponent : IComponent =>
            Dispatcher.InvokeAsync(() => RenderRootComponentAsync(AssignRootComponentId(InstantiateComponent(typeof(TComponent))), ParameterView.FromDictionary(parameters)));

        protected override void HandleException(Exception exception) => ExceptionDispatchInfo.Capture(exception).Throw();

        protected override Task UpdateDisplayAsync(in RenderBatch renderBatch) => Task.CompletedTask;
    }
#pragma warning restore BL0006

    // Rendering to HTML runs no scripts; the navigation lock only asks the browser once it's interactive.
    private sealed class NoScripts : Microsoft.JSInterop.IJSRuntime
    {
        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, object?[]? args) => throw new InvalidOperationException("No browser.");

        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, CancellationToken cancellationToken, object?[]? args) => throw new InvalidOperationException("No browser.");
    }

    /// <summary>
    /// After a save, a page with the bar takes what it sent as saved instead of reading the whole form again, so nothing
    /// typed while the save ran is overwritten (HomePort's copy-then-take; follow-up from #114).
    /// </summary>
    [Fact]
    public void Saving_never_reloads_the_form_over_what_is_being_typed()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Rigging.slnx")))
        {
            root = root.Parent;
        }

        Assert.NotNull(root);
        var reloads = Directory.EnumerateFiles(Path.Combine(root.FullName, "src", "Rigging.Web"), "*.razor", SearchOption.AllDirectories)
            .Where(f => !f.EndsWith("UnsavedChangesBar.razor", StringComparison.Ordinal))
            .Select(f => (File: Path.GetFileName(f), Text: File.ReadAllText(f)))
            .Where(p => p.Text.Contains("<UnsavedChangesBar", StringComparison.Ordinal))
            .Select(p => (p.File, Save: System.Text.RegularExpressions.Regex.Match(p.Text, @"private async Task SaveAsync\([^)]*\)\s*\{.*?\n    \}", System.Text.RegularExpressions.RegexOptions.Singleline).Value))
            .Where(p => p.Save.Length == 0 || p.Save.Contains("Load();", StringComparison.Ordinal) || p.Save.Contains("LoadAsync(", StringComparison.Ordinal))
            .Select(p => p.File)
            .ToList();
        Assert.Empty(reloads);
    }
}
