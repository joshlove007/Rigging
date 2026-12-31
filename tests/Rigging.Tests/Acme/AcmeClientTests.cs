using System.Collections.Concurrent;
using Rigging.Agent.Acme;
using Rigging.Agent.Secrets;

namespace Rigging.Tests.Acme;

public sealed class AcmeClientTests : IDisposable
{
    private static readonly AcmeTimings Fast = new()
    {
        PollTimeout = TimeSpan.FromMilliseconds(400),
        PollInterval = TimeSpan.FromMilliseconds(10),
        PropagationTimeout = TimeSpan.FromMilliseconds(300),
        PropagationInterval = TimeSpan.FromMilliseconds(10),
    };

    private readonly string _state = Directory.CreateTempSubdirectory("rigging-acme-").FullName;
    private readonly FakeSolver _dns = new();
    private readonly SecretStore _store;

    public AcmeClientTests() => _store = new SecretStore(_state, TimeProvider.System);

    public void Dispose() => Directory.Delete(_state, recursive: true);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private (AcmeClient Client, FakeAcmeServer Ca, StringWriter Log) Make(IDnsPropagation? propagation = null)
    {
        var ca = new FakeAcmeServer { Txt = _dns.Values };
        var log = new StringWriter();
        return (new AcmeClient(ca, new StoredAcmeAccountKeys(_store), propagation ?? _dns, TimeProvider.System, log, Fast), ca, log);
    }

    [Fact]
    public async Task A_certificate_is_issued_for_a_name_and_its_wildcard_and_the_records_are_removed()
    {
        var (client, ca, _) = Make();
        var (csr, chain, notAfter) = FakeAcmeServer.Make("app.example.com", "*.app.example.com");
        ca.ChainPem = chain;

        var result = await client.IssueAsync(new AcmeOrder(csr, ["app.example.com", "*.app.example.com"], FakeAcmeServer.Directory), _dns, Ct);

        Assert.True(result.Ok, result.Message);
        Assert.Equal(chain, result.ChainPem);
        Assert.Equal(notAfter, result.NotAfter);
        Assert.Equal(csr, ca.FinalizedCsr);
        // Both challenges are under the bare name, without "*." or "_acme-challenge.", and both are gone afterwards.
        Assert.Equal(["app.example.com", "app.example.com"], _dns.Presented);
        Assert.Empty(_dns.Live);
        // The account key went into the secret store, and is used again for the next order.
        var stored = Assert.Single(_store.List(StoredAcmeAccountKeys.Prefix));
        Assert.Equal(StoredAcmeAccountKeys.Kind, stored.Kind);
        var (secondClient, secondCa, _) = Make();
        secondCa.ChainPem = chain;
        Assert.True((await secondClient.IssueAsync(new AcmeOrder(csr, ["app.example.com"], FakeAcmeServer.Directory), _dns, Ct)).Ok);
        Assert.Equal(stored.Value, Assert.Single(_store.List(StoredAcmeAccountKeys.Prefix)).Value);
    }

    [Theory]
    [InlineData("victim.example.net")]
    [InlineData("*.app.example.com")]
    public async Task An_authorization_for_a_name_the_order_didnt_ask_for_is_refused_before_any_record(string foreign)
    {
        var (client, ca, _) = Make();
        var (csr, chain, _) = FakeAcmeServer.Make("app.example.com");
        ca.ChainPem = chain;
        ca.ForeignName = foreign;

        var result = await client.IssueAsync(new AcmeOrder(csr, ["app.example.com"], FakeAcmeServer.Directory), _dns, Ct);

        Assert.False(result.Ok);
        Assert.Equal("acme.bad-answer", result.ErrorCode);
        Assert.Empty(_dns.Presented);
    }

    [Fact]
    public async Task A_bad_nonce_is_retried_with_the_fresh_one()
    {
        var (client, ca, _) = Make();
        var (csr, chain, _) = FakeAcmeServer.Make("app.example.com");
        ca.ChainPem = chain;
        ca.BadNonces = 2;

        var result = await client.IssueAsync(new AcmeOrder(csr, ["app.example.com"], FakeAcmeServer.Directory), _dns, Ct);

        Assert.True(result.Ok, result.Message);
        Assert.Equal(2, ca.BadNoncesSent);
    }

    [Fact]
    public async Task Bad_nonces_without_end_give_up_with_a_code()
    {
        var (client, ca, _) = Make();
        ca.BadNonces = 100;

        var result = await client.IssueAsync(new AcmeOrder(FakeAcmeServer.Make("app.example.com").Csr, ["app.example.com"], FakeAcmeServer.Directory), _dns, Ct);

        Assert.Equal("acme.badNonce", result.ErrorCode);
        Assert.Equal(4, ca.BadNoncesSent);
    }

    [Fact]
    public async Task A_challenge_the_CA_cant_validate_fails_with_its_reason_and_removes_the_record()
    {
        var (client, _, _) = Make();
        _dns.Corrupt = true;

        var result = await client.IssueAsync(new AcmeOrder(FakeAcmeServer.Make("app.example.com").Csr, ["app.example.com"], FakeAcmeServer.Directory), _dns, Ct);

        Assert.False(result.Ok);
        Assert.Equal("acme.challenge-invalid", result.ErrorCode);
        Assert.Contains("No TXT record with the right value", result.Message, StringComparison.Ordinal);
        Assert.Empty(_dns.Live);
    }

    [Fact]
    public async Task A_rate_limit_comes_back_as_its_code_with_when_to_try_again()
    {
        var (client, ca, _) = Make();
        ca.RateLimited = true;

        var result = await client.IssueAsync(new AcmeOrder(FakeAcmeServer.Make("app.example.com").Csr, ["app.example.com"], FakeAcmeServer.Directory), _dns, Ct);

        Assert.Equal("acme.rateLimited", result.ErrorCode);
        Assert.Contains("try again after", result.Message, StringComparison.Ordinal);
        Assert.Empty(_dns.Presented);
    }

    [Fact]
    public async Task An_authorization_that_never_finishes_times_out_and_removes_the_record()
    {
        var (client, ca, _) = Make();
        ca.NeverValidates = true;

        var result = await client.IssueAsync(new AcmeOrder(FakeAcmeServer.Make("app.example.com").Csr, ["app.example.com"], FakeAcmeServer.Directory), _dns, Ct);

        Assert.Equal("acme.timeout", result.ErrorCode);
        Assert.Empty(_dns.Live);
    }

    [Fact]
    public async Task The_CA_isnt_asked_to_validate_until_the_record_shows_on_the_name_servers()
    {
        var (client, ca, _) = Make(new NeverVisible());

        var result = await client.IssueAsync(new AcmeOrder(FakeAcmeServer.Make("app.example.com").Csr, ["app.example.com"], FakeAcmeServer.Directory), _dns, Ct);

        Assert.Equal("dns.not-propagated", result.ErrorCode);
        Assert.DoesNotContain(ca.Requests, r => r.StartsWith("POST /chall/", StringComparison.Ordinal));
        Assert.Empty(_dns.Live);
    }

    [Fact]
    public async Task A_solver_refusal_ends_the_order_with_its_code()
    {
        var (client, _, _) = Make();
        _dns.Refuse = "dns.duckdns-one-txt";

        var result = await client.IssueAsync(new AcmeOrder(FakeAcmeServer.Make("app.example.com").Csr, ["app.example.com"], FakeAcmeServer.Directory), _dns, Ct);

        Assert.Equal("dns.duckdns-one-txt", result.ErrorCode);
    }

    [Fact]
    public async Task Only_an_https_directory_is_used()
    {
        var (client, ca, _) = Make();

        var result = await client.IssueAsync(new AcmeOrder([1], ["app.example.com"], new Uri("http://acme.example.test/directory")), _dns, Ct);

        Assert.Equal("acme.directory", result.ErrorCode);
        Assert.Empty(ca.Requests);
    }

    [Fact]
    public void Production_is_the_default_and_staging_is_a_setting()
    {
        Assert.Equal(AcmeDirectories.LetsEncrypt, AcmeDirectories.For(null));
        Assert.Equal(AcmeDirectories.LetsEncrypt, AcmeDirectories.For("production"));
        Assert.Equal(AcmeDirectories.LetsEncryptStaging, AcmeDirectories.For("staging"));
        Assert.Equal("acme.rateLimited", AcmeClient.Code("urn:ietf:params:acme:error:rateLimited"));
        Assert.Null(AcmeClient.Code("urn:other:rateLimited"));
        Assert.Null(AcmeClient.Code("urn:ietf:params:acme:error:has space"));
    }

    private sealed class NeverVisible : IDnsPropagation
    {
        public Task<bool> VisibleAsync(string fqdn, string value, CancellationToken ct) => Task.FromResult(false);
    }

    /// <summary>A DNS zone in memory: what was presented, what's still there, and what the CA would see.</summary>
    private sealed class FakeSolver : IDnsChallengeSolver, IDnsPropagation
    {
        private readonly ConcurrentDictionary<Guid, (string Fqdn, string Value)> _live = new();

        public ConcurrentQueue<string> PresentedQueue { get; } = new();

        public IReadOnlyList<string> Presented => [.. PresentedQueue];

        public ICollection<(string Fqdn, string Value)> Live => _live.Values;

        public bool Corrupt { get; set; }

        public string? Refuse { get; set; }

        public IReadOnlyList<string> Values(string fqdn) => [.. _live.Values.Where(v => v.Fqdn == fqdn).Select(v => v.Value)];

        public Task<IAsyncDisposable> PresentAsync(string name, string txtValue, CancellationToken ct)
        {
            if (Refuse is { } code)
            {
                throw new AcmeFailure(code, "Refused by the test.");
            }

            PresentedQueue.Enqueue(name);
            var id = Guid.NewGuid();
            _live[id] = ($"_acme-challenge.{name}", Corrupt ? "wrong" : txtValue);
            return Task.FromResult<IAsyncDisposable>(new Gone(() => _live.TryRemove(id, out _)));
        }

        public Task<bool> VisibleAsync(string fqdn, string value, CancellationToken ct) =>
            Task.FromResult(Corrupt || Values(fqdn).Contains(value));

        private sealed class Gone(Action remove) : IAsyncDisposable
        {
            public ValueTask DisposeAsync()
            {
                remove();
                return ValueTask.CompletedTask;
            }
        }
    }
}
