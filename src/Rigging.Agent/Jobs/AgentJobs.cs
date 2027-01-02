using System.Security.Cryptography;
using System.Text.Json;
using Rigging.Agent.Library;
using Rigging.Contracts;

namespace Rigging.Agent.Jobs;

/// <summary>A job's change that may or may not have happened: the job ends as unknown, not as failed.</summary>
internal sealed class AgentUnconfirmed(string message, Exception inner) : Exception(message, inner);

/// <summary>
/// The changes that can take a while (installs, redeploys). They run on the agent's own lifetime, not the request's,
/// so a dropped connection doesn't cut one off. Kept in memory: after a restart a job is unknown.
/// </summary>
internal sealed class AgentJobs(TextWriter log, TimeProvider time) : IDisposable
{
    private const int Kept = 100;

    private readonly Lock _lock = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly List<Job> _jobs = [];

    private sealed class Job(string id, string? key, string what)
    {
        public string Id => id;

        public string? Key => key;

        public string What => what;

        public JobResult Result { get; set; } = new(id, JobStates.Running);

        public Task Task { get; set; } = Task.CompletedTask;
    }

    /// <summary>Cancelled when the agent stops: for the part of a job its time limit mustn't cut off.</summary>
    public CancellationToken Stopping => _stop.Token;

    /// <summary>
    /// Starts <paramref name="work"/>, which returns what to say when it succeeds. While a job with the same
    /// <paramref name="key"/> runs, the same request gets that job back and a different one is refused.
    /// </summary>
    public JobResult Start(string what, string? key, TimeSpan limit, Func<CancellationToken, Task<string>> work)
    {
        lock (_lock)
        {
            if (key is not null && _jobs.Find(j => j.Key == key && j.Result.State == JobStates.Running) is { } running)
            {
                return running.What == what
                    ? running.Result
                    : new(null, JobStates.Failed, "Another change to this app is still running. Try again when it's done.");
            }

            if (_jobs.Count >= Kept && _jobs.FindIndex(j => j.Result.State != JobStates.Running) is var done and >= 0)
            {
                _jobs.RemoveAt(done);
            }

            var job = new Job(Convert.ToHexString(RandomNumberGenerator.GetBytes(8)), key, what);
            _jobs.Add(job);
            job.Task = Task.Run(() => RunAsync(job, what, limit, work));
            return job.Result;
        }
    }

    public JobResult Get(string id)
    {
        lock (_lock)
        {
            return _jobs.Find(j => j.Id == id)?.Result
                ?? new(id, JobStates.Unknown, "The agent doesn't know that job: it may have restarted. Check the result.");
        }
    }

    /// <summary>Waits a little for a job, so quick ones answer at once.</summary>
    public async Task<JobResult> WaitAsync(string id, TimeSpan wait, CancellationToken ct)
    {
        Task task;
        lock (_lock)
        {
            task = _jobs.Find(j => j.Id == id)?.Task ?? Task.CompletedTask;
        }

        await Task.WhenAny(task, Task.Delay(wait, ct));
        return Get(id);
    }

    public void Dispose()
    {
        _stop.Cancel();
        _stop.Dispose();
    }

    private async Task RunAsync(Job job, string what, TimeSpan limit, Func<CancellationToken, Task<string>> work)
    {
        var stopping = _stop.Token;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        timeout.CancelAfter(limit);
        JobResult result;
        try
        {
            result = new(job.Id, JobStates.Succeeded, await work(timeout.Token));
        }
        catch (Exception e)
        {
            var message = e switch
            {
                AgentRefusal or ArcaneException or AgentUnconfirmed => e.Message,
                OperationCanceledException => stopping.IsCancellationRequested
                    ? "The agent stopped before it finished. Check the result."
                    : "It took too long. Check the result.",
                ArcaneUnreachableException => e.Message,
                // Arcane's connection errors are the ones above, so this one is Docker's.
                HttpRequestException or IOException => "The agent couldn't reach Docker on this host.",
                _ => "Something went wrong on the agent. Its log says why.",
            };
            var said = e switch
            {
                ArcaneException arcane => arcane.Detail,
                AgentUnconfirmed { InnerException: ArcaneException arcane } => arcane.Detail,
                AgentUnconfirmed => e.InnerException?.Message,
                ArcaneUnreachableException => e.InnerException?.Message,
                _ => e.Message,
            };
            if (said is { } detail)
            {
                await LogAsync($"{what}: {ReadCommands.TerminalSafe(detail)}");
            }

            result = new(job.Id, e is AgentUnconfirmed ? JobStates.Unknown : JobStates.Failed, message);
        }

        lock (_lock)
        {
            job.Result = result;
        }

        await LogAsync($"{what}: {result.State}. {result.Message}");
    }

    private Task LogAsync(string line) =>
        log.WriteLineAsync($"{time.GetUtcNow().UtcDateTime:u} {line}");
}
