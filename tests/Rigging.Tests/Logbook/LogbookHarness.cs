using System.Buffers.Text;
using System.Data.Common;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Logbook;

namespace Rigging.Tests.Logbook;

/// <summary>A clock the test moves: the wall clock and the monotonic one together, or the wall clock alone.</summary>
internal sealed class LogbookTime : TimeProvider
{
    private DateTimeOffset _now = new(2026, 12, 22, 14, 0, 0, TimeSpan.Zero);
    private long _ticks = TimeSpan.TicksPerDay;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override DateTimeOffset GetUtcNow() => _now;

    public override long GetTimestamp() => _ticks;

    // A wait the sender makes inside a call (the disconnect event's retries) passes at once, on this clock.
    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        Advance(dueTime);
        return base.CreateTimer(callback, state, TimeSpan.Zero, period);
    }

    public void Advance(TimeSpan by)
    {
        _now += by;
        _ticks += by.Ticks;
    }

    /// <summary>A wall-clock jump, as from NTP or a wrong setting: no time passes.</summary>
    public void Jump(TimeSpan by) => _now += by;
}

/// <summary>One request the fake HomePort got.</summary>
internal sealed record Received(string Method, string Path, byte[] Body, string? Signature, string? Token)
{
    public JsonElement Json => JsonDocument.Parse(Body).RootElement;

    public string Type => Json.GetProperty("type").GetString()!;
}

/// <summary>
/// Enough of HomePort's intake to pair with and send to: it checks the token, the strict parser and the signature against
/// the registered key. <see cref="Answer"/> overrides what it says.
/// </summary>
internal sealed class FakeHomePort : HttpMessageHandler, IHttpClientFactory
{
    public const string Token = "example-events-token-0123456789";
    public const string HomeportId = "00112233445566778899aabbccddeeff";

    private byte[]? _spki;
    private string? _source;

    public List<Received> Requests { get; } = [];

    /// <summary>Events answered with <c>202</c>.</summary>
    public List<Received> Accepted { get; } = [];

    public string State { get; set; } = "pending";

    public bool Down { get; set; }

    /// <summary>A new token was made in HomePort: any is taken.</summary>
    public bool AnyToken { get; set; }

    /// <summary>The key a status answer names, when not the registered one.</summary>
    public string? StatusKeyId { get; set; }

    public DateTimeOffset? Date { get; set; }

    /// <summary>A forced answer for a request, or null to behave.</summary>
    public Func<Received, (int Status, string? Code, int? RetryAfter)?>? Answer { get; set; }

    public IEnumerable<Received> Events => Requests.Where(r => r.Path.EndsWith("/events", StringComparison.Ordinal));

    public IEnumerable<Received> AcceptedEvents(bool heartbeats = false) =>
        Accepted.Where(r => heartbeats || r.Type != "io.logbook.source.heartbeat.v1");

    public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var received = new Received(request.Method.Method, request.RequestUri!.AbsolutePath,
            request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(cancellationToken),
            request.Headers.TryGetValues("Logbook-Signature", out var values) ? values.Single() : null,
            request.Headers.Authorization?.Parameter);
        Requests.Add(received);
        if (Down)
        {
            throw new HttpRequestException("connection refused");
        }

        if (Answer?.Invoke(received) is { } forced)
        {
            return Reply(forced.Status, forced.Status == 202 ? new { status = "accepted" } : new { code = forced.Code }, forced.RetryAfter);
        }

        if (received.Token != Token && !AnyToken)
        {
            return Reply(401, new { code = "auth.token-refused" });
        }

        if (received.Method == "DELETE")
        {
            State = "revoked";
            return Reply(204, null);
        }

        if (received.Method == "GET")
        {
            return Reply(200, Source());
        }

        if (received.Path.EndsWith("/sources", StringComparison.Ordinal))
        {
            var body = received.Json;
            _source = body.GetProperty("source").GetString();
            _spki = Convert.FromBase64String(body.GetProperty("publicKey").GetString()!);
            return Reply(201, Source());
        }

        if (LogbookParser.Parse(received.Body, "rigging") is null)
        {
            return Reply(400, new { code = "invalid-envelope" });
        }

        if (!Verified(received))
        {
            return Reply(400, new { code = "bad-signature" });
        }

        if (State != "approved")
        {
            return Reply(403, new { code = "source-" + State });
        }

        Accepted.Add(received);
        return Reply(202, new { status = "accepted" });
    }

    public bool Verified(Received received)
    {
        var parts = received.Signature?.Split('"');
        if (_spki is null || parts is not ["keyid=", var keyId, ", sig=", var signature, ""] || keyId != LogbookKeys.KeyId(_spki))
        {
            return false;
        }

        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(_spki, out _);
        byte[] signed = [.. "logbook/event/v1\n"u8, .. received.Body];
        return key.VerifyData(signed, Base64Url.DecodeFromChars(signature), HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    private object Source() => new { source = _source, state = State, homeportId = HomeportId, keyId = StatusKeyId ?? (_spki is null ? null : LogbookKeys.KeyId(_spki)), generation = 1 };

    private HttpResponseMessage Reply(int status, object? body, int? retryAfter = null)
    {
        var response = new HttpResponseMessage((HttpStatusCode)status);
        if (body is not null)
        {
            response.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        }

        if (retryAfter is { } seconds)
        {
            response.Headers.RetryAfter = new(TimeSpan.FromSeconds(seconds));
        }

        response.Headers.Date = Date;
        return response;
    }
}

/// <summary>Queues what a test hands it, once, as a producer of events would.</summary>
internal sealed class TestProducer : ILogbookProducer
{
    public List<(LogbookDraft Draft, DateTimeOffset Time)> Next { get; } = [];

    public bool Fails { get; set; }

    public Task<LogbookBatch> ReadAsync(RiggingDb db, long after, CancellationToken ct)
    {
        if (Fails)
        {
            throw new InvalidOperationException("an unreadable record");
        }

        var batch = new LogbookBatch([.. Next], after);
        Next.Clear();
        return Task.FromResult(batch);
    }
}

/// <summary>Thousands of small commits in these tests needn't reach the disk.</summary>
internal sealed class NoFlush : DbConnectionInterceptor
{
    private static void Off(DbConnection connection)
    {
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA synchronous = OFF";
        command.ExecuteNonQuery();
    }

    public override void ConnectionOpened(DbConnection connection, ConnectionEndEventData eventData) => Off(connection);

    public override Task ConnectionOpenedAsync(DbConnection connection, ConnectionEndEventData eventData, CancellationToken cancellationToken = default)
    {
        Off(connection);
        return Task.CompletedTask;
    }
}

/// <summary>The sender alone, on a real database, against <see cref="FakeHomePort"/> and a clock the test moves.</summary>
internal sealed class LogbookHarness : IAsyncDisposable
{
    private readonly DirectoryInfo _data = Directory.CreateTempSubdirectory("rigging-logbook-");
    private readonly ServiceProvider _services;
    private readonly EphemeralDataProtectionProvider _protection = new();
    private readonly string _connection;

    public LogbookHarness()
    {
        _connection = new SqliteConnectionStringBuilder { DataSource = Path.Combine(_data.FullName, "rigging.db") }.ToString();
        _services = new ServiceCollection().AddDbContext<RiggingDb>(o => o.UseSqlite(_connection).AddInterceptors(new NoFlush())).BuildServiceProvider();
        Keys = LogbookKeys.ForDataPath(_data.FullName);
        Service = NewService();
    }

    public static CancellationToken Ct => TestContext.Current.CancellationToken;

    public LogbookTime Time { get; } = new();

    public FakeHomePort HomePort { get; } = new();

    public TestProducer Producer { get; } = new();

    public LogbookKeys Keys { get; }

    public LogbookService Service { get; private set; }

    public string KeyDirectory => Path.Combine(_data.FullName, "keys", "events");

    private LogbookService NewService()
    {
        var service = new LogbookService(_services.GetRequiredService<IServiceScopeFactory>(), new LogbookClient(HomePort), Keys,
            _protection, Time, new LogbookTiming(System.Threading.Timeout.InfiniteTimeSpan), NullLogger<LogbookService>.Instance);
        service.Use([Producer]);
        return service;
    }

    /// <summary>A new process on the same data: in-memory schedules and the monotonic clock start over.</summary>
    public void Restart()
    {
        Service.Dispose();
        Service = NewService();
    }

    public static async Task<LogbookHarness> CreateAsync()
    {
        var harness = new LogbookHarness();
        await harness.QueryAsync(async db =>
        {
            await db.Database.MigrateAsync(Ct);
            return true;
        });
        return harness;
    }

    public Task<string?> PairAsync(string token = FakeHomePort.Token) => Service.PairAsync(
        "https://home.example.com", token, "example-read-token", new Uri("https://rigging.example.com"), new Actor("admin alex"), Ct);

    /// <summary>Paired and approved, with the first requests forgotten.</summary>
    public async Task ApproveAsync()
    {
        Assert.Null(await PairAsync());
        await TickAsync();
        HomePort.State = "approved";
        await TickAsync(TimeSpan.FromMinutes(1));
        Assert.Equal(LogbookPhase.Approved, (await StateAsync()).Pairing!.Phase);
        HomePort.Requests.Clear();
        HomePort.Accepted.Clear();
    }

    public async Task TickAsync(TimeSpan advance = default)
    {
        Time.Advance(advance);
        await Service.TickAsync(Ct);
    }

    public void Queue(LogbookDraft draft) => Producer.Next.Add((draft, Time.GetUtcNow()));

    public static LogbookDraft Admin(string name = "alex") => LogbookDraft.Important(
        LogbookCatalogue.AdminChanged, "rigging", ("admin", name), ("change", "disabled"), ("by", "sam"), ("link", "/settings/admins"));

    public static LogbookDraft Ordinary(string severity = "info") =>
        new("io.rigging.test.happened.v1", severity, "rigging", [("link", "/audit")]);

    public async Task<T> QueryAsync<T>(Func<RiggingDb, Task<T>> query)
    {
        await using var scope = _services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<RiggingDb>());
    }

    public Task<List<LogbookOutboxEntry>> OutboxAsync() =>
        QueryAsync(db => db.LogbookOutbox.AsNoTracking().OrderBy(e => e.Id).ToListAsync(Ct));

    public Task<LogbookState> StateAsync() => QueryAsync(db => LogbookState.LoadAsync(db, Ct));

    public Task<List<string>> AuditAsync() => QueryAsync(db => db.Audit.OrderBy(a => a.Id).Select(a => a.Action).ToListAsync(Ct));

    public async ValueTask DisposeAsync()
    {
        Service.Dispose();
        await _services.DisposeAsync();
        using (var pooled = new SqliteConnection(_connection))
        {
            SqliteConnection.ClearPool(pooled);
        }

        _data.Delete(recursive: true);
    }
}
