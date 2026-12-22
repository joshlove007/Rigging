using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Rigging.Contracts;
using Rigging.Web.Api;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Status;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

/// <summary>
/// The control plane with a public URL, every log line captured, and the client address taken from an
/// <c>X-Test-Client</c> header, so each test's refused tokens count against its own address.
/// </summary>
public sealed class ApiFixture : IAsyncDisposable
{
    public const string PublicUrl = "https://rigging.example.com";

    public ApiFixture()
    {
        App = Root.WithWebHostBuilder(builder => builder
            .UseSetting(Rigging.Web.Hosting.PublicUrl.Setting, PublicUrl)
            .ConfigureLogging(logging => logging.AddProvider(Logs).AddFilter<CapturingLogs>(_ => true))
            .ConfigureTestServices(services => services.AddSingleton<IStartupFilter, TestClientAddress>()));
    }

    public RiggingFactory Root { get; } = new();

    public CapturingLogs Logs { get; } = new();

    public WebApplicationFactory<Program> App { get; }

    public async ValueTask DisposeAsync()
    {
        await App.DisposeAsync();
        await Root.DisposeAsync();
    }

    private sealed class TestClientAddress : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((http, nextMiddleware) =>
            {
                if (IPAddress.TryParse(http.Request.Headers["X-Test-Client"].ToString(), out var address))
                {
                    http.Connection.RemoteIpAddress = address;
                }

                return nextMiddleware(http);
            });
            next(app);
        };
    }
}

/// <summary>Every log line, formatted, with every structured value too.</summary>
public sealed class CapturingLogs : ILoggerProvider, ILogger
{
    public ConcurrentQueue<string> Lines { get; } = new();

    public string All => string.Join('\n', Lines);

    public ILogger CreateLogger(string categoryName) => this;

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull
    {
        Lines.Enqueue("scope: " + state);
        return null;
    }

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        Lines.Enqueue(formatter(state, exception) + " " + exception);
        if (state is IEnumerable<KeyValuePair<string, object?>> values)
        {
            foreach (var (key, value) in values)
            {
                Lines.Enqueue($"{key}={value}");
            }
        }
    }

    public void Dispose()
    {
    }
}

internal static class ApiSupport
{
    private static int _nextClient;

    /// <summary>A client with its own address (192.0.2.x), so its refused tokens don't throttle other tests.</summary>
    public static HttpClient Client(WebApplicationFactory<Program> app, string? token = null)
    {
        var client = app.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false,
            HandleCookies = false,
        });
        var n = Interlocked.Increment(ref _nextClient);
        client.DefaultRequestHeaders.Add("X-Test-Client", $"198.51.{n / 250}.{(n % 250) + 1}");
        if (token is not null)
        {
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return client;
    }

    public static async Task<(Admin Admin, string Token)> AdminWithTokenAsync(WebApplicationFactory<Program> app, string name, int days = 7)
    {
        var admin = await AddAdminAsync(app, name);
        return (admin, await CreateTokenAsync(app, admin, days));
    }

    public static async Task<Admin> AddAdminAsync(WebApplicationFactory<Program> app, string name)
    {
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var admin = new Admin { UserName = name, PasswordHash = "x", CreatedAt = DateTimeOffset.UtcNow, TotpSecretProtected = "x" };
        db.Admins.Add(admin);
        await db.SaveChangesAsync(Ct);
        return admin;
    }

    public static async Task<string> CreateTokenAsync(
        WebApplicationFactory<Program> app, Admin admin, int days = 7, string name = "Claude Code on test", string? onlyFrom = null)
    {
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var (token, _) = await ApiTokens.CreateAsync(db, admin.Id, $"admin {admin.UserName}", null, name, days, onlyFrom, TimeProvider.System, Ct);
        return token;
    }

    /// <summary>A sign-in session for <paramref name="admin"/>; returns the cookie's token.</summary>
    public static async Task<string> SessionAsync(WebApplicationFactory<Program> app, Admin admin)
    {
        var token = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
        var now = DateTimeOffset.UtcNow;
        await WithDbAsync(app, async db =>
        {
            db.AdminSessions.Add(new AdminSession
            {
                Id = AdminSessions.HashToken(token),
                AdminId = admin.Id,
                CreatedAt = now,
                LastSeenAt = now,
                ExpiresAt = now + AdminSessions.IdleTimeout,
            });
            await db.SaveChangesAsync(Ct);
        });
        return token;
    }

    public static async Task WithDbAsync(WebApplicationFactory<Program> app, Func<RiggingDb, Task> action)
    {
        await using var scope = app.Services.CreateAsyncScope();
        await action(scope.ServiceProvider.GetRequiredService<RiggingDb>());
    }

    /// <summary>Adds a paired host and, when given, its stored inventory.</summary>
    public static Task AddHostAsync(WebApplicationFactory<Program> app, string id, string name, InventorySnapshot? snapshot = null) =>
        WithDbAsync(app, async db =>
        {
            db.Hosts.Add(new AgentHost
            {
                Id = id,
                Name = name,
                AgentSigningKey = "key-" + id,
                Fingerprint = "anchor-maple-river",
                PairedAt = DateTimeOffset.UtcNow,
            });
            if (snapshot is not null)
            {
                db.Inventories.Add(new InventoryRecord
                {
                    HostId = id,
                    TakenAt = snapshot.At,
                    SnapshotJson = JsonSerializer.Serialize(snapshot, RiggingJson.Options),
                    HostFactsJson = JsonSerializer.Serialize(
                        new HostFacts("0.1.0", "linux", "x64", "27.0", "2.29", null, snapshot.At), RiggingJson.Options),
                });
            }

            await db.SaveChangesAsync(Ct);
            // As the Hosts page does after a change, so the next read doesn't serve the cached report.
            app.Services.GetRequiredService<StatusService>().MarkStale();
        });

    public static async Task<JsonElement> JsonAsync(HttpResponseMessage response)
    {
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Ct));
        return doc.RootElement.Clone();
    }

    /// <summary>Asserts an RFC 9457 problem with this status and code, and returns its body text.</summary>
    public static async Task<string> AssertProblemAsync(HttpResponseMessage response, HttpStatusCode status, string code)
    {
        Assert.Equal(status, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var body = await response.Content.ReadAsStringAsync(Ct);
        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        Assert.Equal((int)status, root.GetProperty("status").GetInt32());
        Assert.Equal(code, root.GetProperty("code").GetString());
        Assert.EndsWith("#" + code, root.GetProperty("type").GetString(), StringComparison.Ordinal);
        Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("title").GetString()));
        Assert.True(root.TryGetProperty("traceId", out _));
        return body;
    }
}
