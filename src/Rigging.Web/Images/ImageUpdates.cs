using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;

namespace Rigging.Web.Images;

/// <summary>One image's last check, and since when its update has been there (<see cref="Since"/>).</summary>
public sealed record ImageCheck(ImageUpdate Update, DateTimeOffset? Since)
{
    public bool Available => Update.State == ImageUpdateStates.Available;
}

/// <summary>A host's images, as last checked.</summary>
public sealed record HostImageChecks(DateTimeOffset CheckedAt, IReadOnlyList<ImageCheck> Images)
{
    /// <summary>The check for <paramref name="reference"/> with the digest the container runs, or null.</summary>
    public ImageCheck? For(ImageInfo image) =>
        Images.FirstOrDefault(i => i.Update.Reference == image.Reference && i.Update.Local == image.Digest);
}

/// <summary>
/// Update detection (FEAT-003): asks each connected host's agent every <see cref="Interval"/> which of its images'
/// tags now point at a newer digest (<c>images.updates</c>), and keeps the answer per host in the database, with when
/// each update was first seen. Read only: updating is left to Arcane or, later, Rigging's update policy.
/// </summary>
public sealed partial class ImageUpdates(
    AgentConnections connections, IServiceScopeFactory scopes, TimeProvider time, ILogger<ImageUpdates> log) : BackgroundService
{
    public const string KeyPrefix = "images.updates.";
    public static readonly TimeSpan Interval = TimeSpan.FromHours(6);
    public static readonly TimeSpan Tick = TimeSpan.FromMinutes(30);

    // The first look after a start, so a restart doesn't hold anything up.
    public static readonly TimeSpan FirstLook = TimeSpan.FromMinutes(2);

    // The agent may take a while: up to 100 images, one at a time.
    private static readonly TimeSpan CallTimeout = TimeSpan.FromMinutes(5);

    private readonly ConcurrentDictionary<string, HostImageChecks> _hosts = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _locks = new(StringComparer.Ordinal);

    // When each host was last asked, answered or not, so an agent too old for the check isn't asked every tick.
    private readonly ConcurrentDictionary<string, DateTimeOffset> _tried = new(StringComparer.Ordinal);

    /// <summary>The host's last check, or null when there's none yet.</summary>
    public HostImageChecks? For(string hostId) => _hosts.GetValueOrDefault(hostId);

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await LoadAsync(cancellationToken);
        await base.StartAsync(cancellationToken);
    }

    internal async Task LoadAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var rows = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Settings.AsNoTracking()
            .Where(s => s.Key.StartsWith(KeyPrefix)).Select(s => new { s.Key, s.Value }).ToListAsync(ct);
        foreach (var row in rows)
        {
            if (Parse(row.Value) is { } checks)
            {
                _hosts[row.Key[KeyPrefix.Length..]] = checks;
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(FirstLook, time, stoppingToken);
            using var timer = new PeriodicTimer(Tick, time);
            do
            {
                foreach (var hostId in connections.ConnectedHostIds)
                {
                    var last = _tried.TryGetValue(hostId, out var tried) ? tried : For(hostId)?.CheckedAt;
                    if (last is { } then && time.GetUtcNow() - then < Interval - Tick)
                    {
                        continue;
                    }

                    _tried[hostId] = time.GetUtcNow();
                    try
                    {
                        await CheckAsync(hostId, force: false, stoppingToken);
                    }
                    catch (Exception exception) when (exception is not OperationCanceledException && exception is not OutOfMemoryException)
                    {
                        LogFailed(hostId, exception.GetType().Name);
                    }
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    /// <summary>"Check for updates": asks the host now. Returns null, or why it couldn't, in words for the page.</summary>
    public async Task<string?> CheckNowAsync(string hostId, CancellationToken ct)
    {
        try
        {
            await CheckAsync(hostId, force: true, ct);
            return null;
        }
        catch (AgentCallException exception)
        {
            return exception.Code switch
            {
                ChannelErrors.NotConnected or ChannelErrors.Disconnected => "The host's agent isn't connected.",
                ChannelErrors.OpNotAllowed => "The host's agent is too old to check for updates. Update the agent first.",
                ChannelErrors.Timeout => "The agent took too long to answer. Try again in a few minutes.",
                _ => "The agent couldn't check for updates just now.",
            };
        }
    }

    internal async Task CheckAsync(string hostId, bool force, CancellationToken ct)
    {
        var gate = _locks.GetOrAdd(hostId, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct);
        try
        {
            var report = await connections.CallAsync<ImageUpdateReport>(hostId, AgentOps.ImageUpdates, new ImageUpdatesArgs(force), CallTimeout, ct);
            var before = For(hostId);
            var images = (report.Images ?? []).Take(500).Select(update => new ImageCheck(update, Since(before, update, report.CheckedAt))).ToList();
            var checks = new HostImageChecks(time.GetUtcNow(), images);
            await SaveAsync(hostId, checks, ct);
            _hosts[hostId] = checks;
        }
        finally
        {
            gate.Release();
        }
    }

    // The same update (image, local and remote digest) keeps the time it was first seen; a newer one starts again.
    private static DateTimeOffset? Since(HostImageChecks? before, ImageUpdate update, DateTimeOffset now)
    {
        if (update.State != ImageUpdateStates.Available)
        {
            return null;
        }

        var earlier = before?.Images.FirstOrDefault(i => i.Available && i.Update.Reference == update.Reference
            && i.Update.Local == update.Local && i.Update.Remote == update.Remote);
        return earlier?.Since ?? now;
    }

    private async Task SaveAsync(string hostId, HostImageChecks checks, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var key = KeyPrefix + hostId;
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == key, ct);
        if (row is null)
        {
            row = new Setting { Key = key };
            db.Settings.Add(row);
        }

        row.Value = JsonSerializer.Serialize(checks, RiggingJson.Options);
        row.UpdatedAt = time.GetUtcNow();
        await db.SaveChangesAsync(ct);
    }

    private static HostImageChecks? Parse(string? json)
    {
        try
        {
            return string.IsNullOrEmpty(json) ? null : JsonSerializer.Deserialize<HostImageChecks>(json, RiggingJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    [LoggerMessage(LogLevel.Warning, "Checking host {HostId}'s images for updates failed: {Error}")]
    private partial void LogFailed(string hostId, string error);
}
