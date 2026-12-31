using Rigging.Agent.Acme;
using Rigging.Contracts;

namespace Rigging.Agent.Dns;

/// <summary>
/// DNS-01 challenge records for certificate issuing (C26): the only underscore or TXT names Rigging writes besides
/// DuckDNS's own TXT, and only from inside an order (<see cref="AcmeSolver"/>), never from an operation of their own.
/// </summary>
internal sealed partial class DnsRecords
{
    /// <summary>What a challenge record is tagged with in Azure, beside Rigging's ownership tag for A and CNAME records.</summary>
    public const string AcmeTag = "rigging-acme";

    /// <summary>A DuckDNS name holds one TXT value, and every name under it shares it.</summary>
    public const string DuckOneTxt = "dns.duckdns-one-txt";

    // The DuckDNS names with a challenge value in place, so a second value for the same name is refused, not overwritten.
    private readonly Dictionary<string, string> _duckChallenges = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _acme = new(1, 1);

    /// <summary>Where the agent writes what it did; the control plane audits the operation that issues.</summary>
    internal TextWriter Log { get; init; } = TextWriter.Null;

    /// <summary>The solver for one order: DuckDNS names and names in the Azure zones the agent manages.</summary>
    public IDnsChallengeSolver AcmeSolver() => new Solver(this);

    private sealed class Solver(DnsRecords records) : IDnsChallengeSolver
    {
        public Task<IAsyncDisposable> PresentAsync(string name, string txtValue, CancellationToken ct) =>
            records.PresentAsync(name, txtValue, ct);
    }

    private async Task<IAsyncDisposable> PresentAsync(string name, string value, CancellationToken ct)
    {
        var bare = (name ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (bare.StartsWith("*.", StringComparison.Ordinal) || bare.StartsWith('_') || !bare.Contains('.', StringComparison.Ordinal)
            || value is not { Length: > 0 and <= 255 } || !value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
        {
            throw new AcmeFailure("dns.bad-name", "A challenge is for a plain name, with a base64url value.");
        }

        var duck = DuckZones().FirstOrDefault(z => bare == z.Zone || bare.EndsWith("." + z.Zone, StringComparison.Ordinal));
        if (duck.Zone is not null)
        {
            return await PresentDuckAsync(duck, value, ct);
        }

        var zone = Zones().Where(z => bare == z.Zone || bare.EndsWith("." + z.Zone, StringComparison.Ordinal)).MaxBy(z => z.Zone.Length);
        if (zone is null)
        {
            throw new AcmeFailure("dns.no-zone", $"{bare} isn't under a DuckDNS name or DNS zone this host's agent manages.");
        }

        string relative;
        try
        {
            relative = DnsNames.AcmeChallenge(bare, zone.Zone);
        }
        catch (AgentRefusal refusal)
        {
            throw new AcmeFailure("dns.bad-name", refusal.Message);
        }

        await ChangeAzureAsync(zone, relative, add: value, remove: null, ct);
        Log.WriteLine($"ACME: set the challenge TXT record {relative}.{zone.Zone}.");
        return new Removal(async () =>
        {
            using var limit = new CancellationTokenSource(WriteLimit);
            await ChangeAzureAsync(zone, relative, add: null, remove: value, limit.Token);
            Log.WriteLine($"ACME: removed the challenge TXT record {relative}.{zone.Zone}.");
        });
    }

    private async Task<IAsyncDisposable> PresentDuckAsync((string Zone, string Name, string Token) duck, string value, CancellationToken ct)
    {
        await _acme.WaitAsync(ct);
        try
        {
            // DuckDNS keeps one TXT value per name, shared by every name under it: a wildcard and its apex, or two
            // names under one DuckDNS name, can't be answered in one order.
            if (_duckChallenges.TryGetValue(duck.Zone, out var held) && held != value)
            {
                throw new AcmeFailure(DuckOneTxt, $"DuckDNS holds one TXT value for {duck.Zone}, so a wildcard and its own name "
                    + "(or two names under it) can't be in one certificate. Ask for them separately.");
            }

            using var writing = new CancellationTokenSource(WriteLimit);
            var answer = await Duck!.TextAsync(duck.Name, duck.Token, value, writing.Token);
            if (answer.State != DnsStates.Applied)
            {
                throw new AcmeFailure("dns.write-failed", $"DuckDNS didn't take the challenge record for {duck.Zone}: {answer.Message}");
            }

            _duckChallenges[duck.Zone] = value;
            Log.WriteLine($"ACME: set the challenge TXT value of {duck.Zone}.");
        }
        finally
        {
            _acme.Release();
        }

        return new Removal(async () =>
        {
            await _acme.WaitAsync(CancellationToken.None);
            try
            {
                using var limit = new CancellationTokenSource(WriteLimit);
                await Duck!.TextAsync(duck.Name, duck.Token, null, limit.Token);
                _duckChallenges.Remove(duck.Zone);
                Log.WriteLine($"ACME: cleared the challenge TXT value of {duck.Zone}.");
            }
            finally
            {
                _acme.Release();
            }
        });
    }

    // Adds or removes one value of the challenge TXT set, keeping any other value there (a wildcard and its apex share
    // the name). The set goes when Rigging's last value does, and only a set Rigging made.
    private async Task ChangeAzureAsync(DnsSettings zone, string relative, string? add, string? remove, CancellationToken ct)
    {
        await _acme.WaitAsync(ct);
        try
        {
            using var azure = Client(zone);
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    var current = await azure.GetChallengeAsync(relative, ct);
                    var values = (current?.Values ?? []).Where(v => v != remove).ToList();
                    if (add is not null && !values.Contains(add, StringComparer.Ordinal))
                    {
                        values.Add(add);
                    }

                    if (current is { } existing && values.SequenceEqual(existing.Values))
                    {
                        return;
                    }

                    if (current is null && values.Count == 0)
                    {
                        return;
                    }

                    if (values.Count == 0 && current?.Tag != AcmeTag)
                    {
                        // Someone else's set: leave it, empty of Rigging's value isn't possible without deleting theirs.
                        return;
                    }

                    using var writing = new CancellationTokenSource(WriteLimit);
                    await azure.PutChallengeAsync(relative, values, current?.Tag ?? AcmeTag, current?.ETag, writing.Token);
                    return;
                }
                catch (AgentRefusal refusal) when (attempt < 2 && refusal.Message.Contains("(412 ", StringComparison.Ordinal))
                {
                    // Changed since it was read (an ETag mismatch): read it again.
                }
            }
        }
        catch (AgentRefusal refusal)
        {
            throw new AcmeFailure("dns.write-failed", $"Azure didn't take the challenge record: {refusal.Message}");
        }
        catch (Exception e) when (e is HttpRequestException or IOException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            throw new AcmeFailure("dns.write-failed", "Azure didn't confirm the challenge record.");
        }
        finally
        {
            _acme.Release();
        }
    }

    private sealed class Removal(Func<Task> remove) : IAsyncDisposable
    {
        private int _done;

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _done, 1) == 0)
            {
                await remove();
            }
        }
    }
}
