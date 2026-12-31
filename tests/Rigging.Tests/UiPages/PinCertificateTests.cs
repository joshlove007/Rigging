using System.Collections.Concurrent;
using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.RenderTree;
using Microsoft.AspNetCore.Components.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.JSInterop;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Web.Auth;
using Rigging.Web.Components.Setup;
using Rigging.Web.Connections;
using Rigging.Web.Data;

namespace Rigging.Tests.UiPages;

/// <summary>"Pin this certificate" must not send a stored password to a certificate Rigging hasn't kept and recorded.</summary>
public sealed class PinCertificateTests
{
    private static readonly string Pin = string.Join(':', Enumerable.Repeat("AB", 32));

    [Fact]
    public async Task The_pin_is_saved_and_audited_before_the_saved_password_is_sent_anywhere()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var connections = h.Get<ConnectionsService>();
        var saved = await connections.SaveConnectionAsync(new ConnectionDraft(ProviderCatalog.SynologyProxy, "DSM",
            new Dictionary<string, string> { ["url"] = "https://192.168.1.10:5001", ["account"] = "rigging" },
            new Dictionary<string, string> { ["password"] = h.Synology.Password }, HostId: h.HostId), EngineHarness.Admin, h.Ct);
        Assert.True(saved.Ok, saved.Message);
        var connection = Assert.Single((await connections.ListConnectionsAsync(h.Ct)).Connections, c => c.Key == saved.Id);
        // Tried already, so opening the page doesn't try it again.
        await connections.CheckAsync(connection, h.Ct);

        var session = AdminSessions.HashToken(Guid.NewGuid().ToString());
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            var admin = new Admin { UserName = "pin", PasswordHash = "x", CreatedAt = DateTimeOffset.UtcNow, TotpSecretProtected = "x" };
            db.Admins.Add(admin);
            await db.SaveChangesAsync(h.Ct);
            var now = DateTimeOffset.UtcNow;
            db.AdminSessions.Add(new AdminSession { Id = session, AdminId = admin.Id, CreatedAt = now, LastSeenAt = now, ExpiresAt = now.AddHours(1) });
            return await db.SaveChangesAsync(h.Ct);
        });

        var auditedWhenSent = new ConcurrentQueue<bool>();
        h.Synology.OnRequest = () =>
        {
            using var at = h.App.Services.CreateScope();
            var db = at.ServiceProvider.GetRequiredService<RiggingDb>();
            auditedWhenSent.Enqueue(db.Audit.AsNoTracking().Any(a => a.Action == "connections.save" && a.Details!.Contains(Pin)));
        };

        await using var scope = h.App.Services.CreateAsyncScope();
        ((IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<NavigationManager>())
            .Initialize("http://localhost/", "http://localhost/dns");
        using var renderer = new Circuit(new Services(scope.ServiceProvider));
        var panel = await renderer.RenderPanelAsync(session, connection.Kind);
        await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var editing = (Task)Invoke(panel, "EditingAsync", connection)!;
            await editing;
            typeof(ConnectionsPanel).GetField("_edit", BindingFlags.Instance | BindingFlags.NonPublic)!
                .SetValue(panel, editing.GetType().GetProperty("Result")!.GetValue(editing));
            await (Task)Invoke(panel, "PinAsync", Pin)!;
        });

        // The card tries the saved connection next, without being waited for.
        while (auditedWhenSent.IsEmpty)
        {
            await Task.Delay(20, h.Ct);
        }

        Assert.All(auditedWhenSent, Assert.True);
        var after = Assert.Single((await connections.ListConnectionsAsync(h.Ct)).Connections, c => c.Key == saved.Id);
        Assert.Equal(Pin, after.Values["fingerprint"].Value);
    }

    private static object? Invoke(object target, string method, object argument) =>
        target.GetType().GetMethod(method, BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(target, [argument]);

    // The app's services, with a browser that isn't there.
    private sealed class Services(IServiceProvider app) : IServiceProvider, IJSRuntime
    {
        public object? GetService(Type serviceType) => serviceType == typeof(IJSRuntime) ? this
            : app.GetService(serviceType);

        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, object?[]? args) => ValueTask.FromResult(default(TValue)!);

        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, CancellationToken cancellationToken, object?[]? args) =>
            ValueTask.FromResult(default(TValue)!);
    }

#pragma warning disable BL0006 // Renderer internals: the panel's handlers are called on a live instance.
    private sealed class Circuit(IServiceProvider services) : Renderer(services, NullLoggerFactory.Instance)
    {
        public override Dispatcher Dispatcher { get; } = Dispatcher.CreateDefault();

        public async Task<ConnectionsPanel> RenderPanelAsync(string session, ConnectionKind kind)
        {
            ConnectionsPanel? panel = null;
            await Dispatcher.InvokeAsync(async () =>
            {
                panel = (ConnectionsPanel)InstantiateComponent(typeof(ConnectionsPanel));
                var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(AdminClaims.SessionId, session)], "test"));
                typeof(ConnectionsPanel).GetProperty("AuthenticationState", BindingFlags.Instance | BindingFlags.NonPublic)!
                    .SetValue(panel, Task.FromResult(new AuthenticationState(user)));
                await RenderRootComponentAsync(AssignRootComponentId(panel),
                    ParameterView.FromDictionary(new Dictionary<string, object?> { ["Kind"] = kind }));
            });
            return panel!;
        }

        // Parts of the page that want a real browser may fail; the panel's own code is what's tested.
        protected override void HandleException(Exception exception)
        {
        }

        protected override Task UpdateDisplayAsync(in RenderBatch renderBatch) => Task.CompletedTask;
    }
#pragma warning restore BL0006
}
