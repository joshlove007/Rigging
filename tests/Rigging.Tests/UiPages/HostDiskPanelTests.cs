using System.Net;
using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Routing;
using Microsoft.AspNetCore.Components.Server;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using MudBlazor;
using Rigging.Contracts;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Web.Auth;
using Rigging.Web.Components.Parts;
using Rigging.Web.Data;
using Rigging.Web.Framing;

namespace Rigging.Tests.UiPages;

/// <summary>The clean-up question names a host: that host is cleaned, or nothing is.</summary>
public sealed class HostDiskPanelTests
{
    [Theory]
    [InlineData("stays", true)]
    [InlineData("another host", false)]
    [InlineData("closed", false)]
    public async Task A_page_that_moved_on_while_the_question_was_open_cleans_nothing(string meanwhile, bool cleans)
    {
        await using var h = await EngineHarness.StartAsync();
        var key = Path.GetTempFileName();
        await File.WriteAllTextAsync(key, h.Arcane.ApiKey, h.Ct);
        h.AgentEnvironment["RIGGING_ARCANE_URL"] = "http://192.168.1.10:3552";
        h.AgentEnvironment["RIGGING_ARCANE_API_KEY_FILE"] = key;
        h.Docker.Containers = () => [FakeDocker.Container("app-web-1", "nginx:1.27", "app")];
        h.Arcane.Backups = (_, _, _) => (HttpStatusCode.OK, """{"success":true,"data":{}}""");
        var session = AdminSessions.HashToken(Guid.NewGuid().ToString());
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            var admin = new Admin { UserName = "disk", PasswordHash = "x", CreatedAt = DateTimeOffset.UtcNow, TotpSecretProtected = "x" };
            db.Admins.Add(admin);
            await db.SaveChangesAsync(h.Ct);
            var now = DateTimeOffset.UtcNow;
            db.AdminSessions.Add(new AdminSession { Id = session, AdminId = admin.Id, CreatedAt = now, LastSeenAt = now, ExpiresAt = now.AddHours(1) });
            return await db.SaveChangesAsync(h.Ct);
        });

        await using var scope = h.App.Services.CreateAsyncScope();
        ((IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<NavigationManager>())
            .Initialize("http://localhost/", "http://localhost/hosts/nas");
        var dialogs = DispatchProxy.Create<IDialogService, Question>();
        var answer = ((Question)(object)dialogs).Answer;
        var confirm = new ConfirmDialogs(dialogs, new FramedSubmits(null!, TimeProvider.System) { TopLevel = true });
        using var renderer = new Circuit(new Services(scope.ServiceProvider, confirm));

        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(AdminClaims.SessionId, session)], "test"));
        ((IHostEnvironmentAuthenticationStateProvider)scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>())
            .SetAuthenticationState(Task.FromResult(new AuthenticationState(user)));
        var panel = await renderer.RenderAsync(Parameters(h.HostId));
        Task cleaning = null!;
        await renderer.Dispatcher.InvokeAsync(() =>
        {
            cleaning = (Task)typeof(HostDiskPanel).GetMethod("CleanUpAsync", BindingFlags.Instance | BindingFlags.NonPublic)!
                .Invoke(panel, [DiskCleanups.UnusedImages])!;
        });
        await renderer.Dispatcher.InvokeAsync(async () =>
        {
            if (meanwhile == "another host")
            {
                await panel.SetParametersAsync(ParameterView.FromDictionary(Parameters("another")));
            }
            else if (meanwhile == "closed")
            {
                panel.Dispose();
            }

            answer.SetResult(true);
        });
        await cleaning.WaitAsync(TimeSpan.FromSeconds(30), h.Ct);

        await using var read = h.App.Services.CreateAsyncScope();
        var audited = await read.ServiceProvider.GetRequiredService<RiggingDb>().Audit.AsNoTracking()
            .AnyAsync(a => a.Action == "disk.cleanup", h.Ct);
        Assert.Equal(cleans, audited);
        Assert.Equal(cleans, h.Arcane.Requests.Any(r => r.Line.Contains("/images/prune", StringComparison.Ordinal)));
    }

    // Not connected, so the panel asks the host nothing by itself.
    private static Dictionary<string, object?> Parameters(string hostId) =>
        new() { ["HostId"] = hostId, ["HostName"] = "nas", ["Connected"] = false };

    /// <summary>A question the test answers when it likes.</summary>
    public class Question : DispatchProxy
    {
        public TaskCompletionSource<bool?> Answer { get; } = new();

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) =>
            targetMethod?.Name == nameof(IDialogService.ShowMessageBoxAsync) ? Answer.Task : null;
    }

    private sealed class Services(IServiceProvider app, ConfirmDialogs confirm) : IServiceProvider
    {
        public object? GetService(Type serviceType) => serviceType == typeof(ConfirmDialogs) ? confirm : app.GetService(serviceType);
    }

#pragma warning disable BL0006 // Renderer internals: the panel's handler is called on a live instance.
    private sealed class Circuit(IServiceProvider services) : Microsoft.AspNetCore.Components.RenderTree.Renderer(services, NullLoggerFactory.Instance)
    {
        public override Dispatcher Dispatcher { get; } = Dispatcher.CreateDefault();

        public async Task<HostDiskPanel> RenderAsync(Dictionary<string, object?> parameters)
        {
            HostDiskPanel? panel = null;
            await Dispatcher.InvokeAsync(async () =>
            {
                panel = (HostDiskPanel)InstantiateComponent(typeof(HostDiskPanel));
                await RenderRootComponentAsync(AssignRootComponentId(panel), ParameterView.FromDictionary(parameters));
            });
            return panel!;
        }

        protected override void HandleException(Exception exception) =>
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(exception).Throw();

        protected override Task UpdateDisplayAsync(in Microsoft.AspNetCore.Components.RenderTree.RenderBatch renderBatch) => Task.CompletedTask;
    }
#pragma warning restore BL0006
}
