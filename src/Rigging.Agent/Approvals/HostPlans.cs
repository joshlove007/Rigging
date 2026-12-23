using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Approvals;

internal static class PlanStates
{
    public const string Pending = "pending";

    /// <summary>Approved and being written, or the agent stopped before it learnt the outcome.</summary>
    public const string Approved = "approved";

    public const string Applied = "applied";
    public const string Failed = "failed";
    public const string Rejected = "rejected";
    public const string Expired = "expired";
    public const string Undone = "undone";
}

/// <summary>A change waiting for, or given, approval on the host. <see cref="Payload"/> belongs to the op.</summary>
internal sealed record HostPlan(
    string Code, string Op, string State, DateTimeOffset CreatedAt, JsonElement Payload, string? Message = null);

/// <summary>A refusal or failure with a sentence that's safe to show (no secrets, no raw answers).</summary>
internal sealed class PlanException : Exception
{
    public PlanException()
    {
    }

    public PlanException(string message) : base(message)
    {
    }

    public PlanException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

/// <summary>What <c>plans approve</c> or <c>plans undo</c> prints, and exactly what it then does.</summary>
internal sealed record PreparedPlan(IReadOnlyList<string> Lines, JsonElement Payload, Func<CancellationToken, Task> RunAsync);

/// <summary>An op whose changes need approval on the host.</summary>
internal interface IPlanHandler
{
    string Op { get; }

    /// <summary>Checks the plan against the world as it is now.</summary>
    /// <exception cref="PlanException">It must not run.</exception>
    Task<PreparedPlan> PrepareAsync(HostPlan plan, bool undo, CancellationToken ct);
}

/// <summary>The plans, one owner-only file each in <c>plans/</c> under the agent's state folder.</summary>
internal sealed partial class PlanStore(string stateDirectory, TimeProvider time)
{
    /// <summary>How long a plan waits for approval (docs/design-v1.md §3.4).</summary>
    public static readonly TimeSpan PendingLifetime = TimeSpan.FromMinutes(30);

    /// <summary>A control plane can't pile up more than this many unapproved plans.</summary>
    public const int MaxPending = 20;

    private readonly string _folder = Path.Combine(stateDirectory, "plans");
    private readonly Lock _adding = new();

    public HostPlan? Get(string code) =>
        CodeFormat().IsMatch(code) ? Read(Path.Combine(_folder, code + ".json")) : null;

    /// <summary>Oldest first.</summary>
    public IReadOnlyList<HostPlan> List() =>
        !Directory.Exists(_folder)
            ? []
            : [.. Directory.EnumerateFiles(_folder, "*.json").Select(Read).OfType<HostPlan>().OrderBy(p => p.CreatedAt)];

    /// <summary>
    /// A new pending plan, or the pending one that already asks for exactly this. Null when too many are waiting.
    /// </summary>
    public HostPlan? Add(string op, JsonElement payload)
    {
        lock (_adding)
        {
            var plans = List();
            foreach (var old in plans.Where(p => p.State is PlanStates.Expired or PlanStates.Rejected
                && time.GetUtcNow() - p.CreatedAt > TimeSpan.FromDays(1)))
            {
                File.Delete(Path.Combine(_folder, old.Code + ".json"));
            }

            var pending = plans.Where(p => p.State == PlanStates.Pending).ToList();
            if (pending.Find(p => p.Op == op && p.Payload.GetRawText() == payload.GetRawText()) is { } same)
            {
                return same;
            }

            if (pending.Count >= MaxPending)
            {
                return null;
            }

            var hex = Convert.ToHexString(RandomNumberGenerator.GetBytes(4));
            var plan = new HostPlan($"{hex[..4]}-{hex[4..]}", op, PlanStates.Pending, time.GetUtcNow(), payload);
            Save(plan);
            return plan;
        }
    }

    public void Save(HostPlan plan)
    {
        CreateFolder();
        KeyFiles.WriteOwnerOnly(Path.Combine(_folder, plan.Code + ".json"), JsonSerializer.Serialize(plan, RiggingJson.Options));
    }

    /// <summary>Held while a CLI command decides and writes, so two approvals can't both run.</summary>
    /// <exception cref="IOException">Another command holds it.</exception>
    public FileStream LockForDecision()
    {
        CreateFolder();
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(Path.Combine(_folder, ".lock"), options);
    }

    /// <summary>Owner-only, whatever the umask: the agent won't start if others can write here.</summary>
    private void CreateFolder()
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(_folder);
        }
        else
        {
            Directory.CreateDirectory(_folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    private HostPlan? Read(string path)
    {
        try
        {
            var plan = JsonSerializer.Deserialize<HostPlan>(File.ReadAllText(path), RiggingJson.Options);
            return plan is { State: PlanStates.Pending } && time.GetUtcNow() - plan.CreatedAt > PendingLifetime
                ? plan with { State = PlanStates.Expired }
                : plan;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    [GeneratedRegex(@"^[0-9A-F]{4}-[0-9A-F]{4}\z")]
    private static partial Regex CodeFormat();
}
