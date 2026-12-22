using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;

namespace Rigging.Tests.Channel;

public sealed class PairingTests
{
    [Fact]
    public async Task A_code_pairs_once_and_only_its_hash_is_stored()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var code = await AgentTestHost.NewCodeAsync(app);
        var http = app.CreateClient();

        Assert.Matches("^[0-9A-Z]{4}-[0-9A-Z]{4}$", code.Code);
        Assert.Equal(
            "sudo install -d -o 1654 -m 700 /var/lib/rigging-agent && " +
            $"docker run --rm -v /var/lib/rigging-agent:/state joshlove007/rigging-agent pair --url https://rigging.example.com --code {code.Code}",
            code.Command);
        var stored = await AgentTestHost.WithDbAsync(app, db => db.PairingCodes.SingleAsync());
        var bare = code.Code.Replace("-", "", StringComparison.Ordinal);
        Assert.Equal(PairingCodes.Hash(bare), stored.CodeHash);
        Assert.DoesNotContain(bare, stored.CodeHash, StringComparison.OrdinalIgnoreCase);
        var audit = await AgentTestHost.WithDbAsync(app, db => db.Audit.ToListAsync());
        Assert.DoesNotContain(audit, a => (a.Details ?? "").Contains(bare, StringComparison.OrdinalIgnoreCase));

        // Lower case and without the dash still works; the same code a second time doesn't.
        using var first = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(bare.ToLowerInvariant()));
        using var second = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(code.Code));

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        var paired = await first.Content.ReadFromJsonAsync<PairResponse>(RiggingJson.Options, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
        Assert.Contains("code-not-usable", await second.Content.ReadAsStringAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
        var host = await AgentTestHost.WithDbAsync(app, db => db.Hosts.SingleAsync());
        Assert.Equal(paired!.HostId, host.Id);
        Assert.Equal("nas", host.Name);
        Assert.Equal(paired.Fingerprint, host.Fingerprint);
        Assert.Contains(await AgentTestHost.WithDbAsync(app, db => db.Audit.ToListAsync()), a => a.Action == "host.paired");
    }

    [Fact]
    public async Task An_expired_code_is_refused()
    {
        await using var factory = new RiggingFactory();
        var time = new ManualTime();
        var app = AgentTestHost.Create(factory, time);
        var code = await AgentTestHost.NewCodeAsync(app);

        time.Advance(TimeSpan.FromMinutes(11));
        using var response = await AgentTestHost.PairAsync(app.CreateClient(), AgentTestHost.NewRequest(code.Code));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(await AgentTestHost.WithDbAsync(app, db => db.Hosts.ToListAsync()));
        Assert.Contains(await AgentTestHost.WithDbAsync(app, db => db.Audit.ToListAsync()),
            a => a.Action == "pairing.refused" && a.Details!.StartsWith("expired", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Wrong_codes_are_refused_and_burn_live_codes_after_five()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var code = await AgentTestHost.NewCodeAsync(app);
        var http = app.CreateClient();

        for (var i = 0; i < PairingCodes.MaxFailedAttempts; i++)
        {
            using var wrong = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest("ZZZZ-ZZZZ"));
            Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
            Assert.Contains("invalid-code", await wrong.Content.ReadAsStringAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
        }

        using var right = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(code.Code));

        Assert.Equal(HttpStatusCode.BadRequest, right.StatusCode);
        Assert.Empty(await AgentTestHost.WithDbAsync(app, db => db.Hosts.ToListAsync()));
        var refusals = await AgentTestHost.WithDbAsync(app, db => db.Audit.Where(a => a.Action == "pairing.refused").OrderBy(a => a.Id).ToListAsync());
        Assert.Equal(PairingCodes.MaxFailedAttempts + 1, refusals.Count);
        Assert.StartsWith("burned", refusals[^1].Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Bad_keys_are_refused_without_echoing_the_input()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var code = await AgentTestHost.NewCodeAsync(app);
        var http = app.CreateClient();
        using var x25519 = System.Security.Cryptography.X25519DiffieHellman.GenerateKey();

        PairRequest[] bad =
        [
            new(code.Code, "<script>canary-7f3a</script>", null, "0.1.0"),
            new(code.Code, Convert.ToBase64String(x25519.ExportSubjectPublicKeyInfo()), null, "0.1.0"),
            AgentTestHost.NewRequest(code.Code) with { AgentSealingKey = "canary-7f3a" },
            AgentTestHost.NewRequest(code.Code) with { AgentVersion = "canary-7f3a; rm -rf /" },
        ];
        foreach (var request in bad)
        {
            using var response = await AgentTestHost.PairAsync(http, request);
            var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.DoesNotContain("canary", body, StringComparison.Ordinal);
        }

        // None of that used up the code.
        using var good = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(code.Code));
        Assert.Equal(HttpStatusCode.OK, good.StatusCode);
    }

    [Fact]
    public async Task Pairing_is_rate_limited_per_address()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory, pairPermits: 2);
        var http = app.CreateClient();

        for (var i = 0; i < 2; i++)
        {
            using var allowed = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest("ZZZZ-ZZZZ"));
            Assert.Equal(HttpStatusCode.BadRequest, allowed.StatusCode);
        }

        using var limited = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest("ZZZZ-ZZZZ"));
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
    }

    [Fact]
    public async Task A_new_code_for_the_same_name_re_pairs_the_host_and_replaces_its_key()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var http = app.CreateClient();
        using var first = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest((await AgentTestHost.NewCodeAsync(app)).Code));
        var firstHost = await AgentTestHost.WithDbAsync(app, db => db.Hosts.AsNoTracking().SingleAsync());

        var again = await AgentTestHost.NewCodeAsync(app);
        using var second = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(again.Code));

        Assert.Equal(firstHost.Id, again.RePairsHostId);
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        var host = await AgentTestHost.WithDbAsync(app, db => db.Hosts.AsNoTracking().SingleAsync());
        Assert.Equal(firstHost.Id, host.Id);
        Assert.NotEqual(firstHost.AgentSigningKey, host.AgentSigningKey);
        Assert.NotEqual(firstHost.Fingerprint, host.Fingerprint);
    }

    [Theory]
    [InlineData("k7qx-m2pd", "K7QX M2PD")]
    [InlineData("O1IL-0000", "0111-0000")]
    public void Codes_are_read_case_insensitively_with_lookalikes_mapped(string typed, string canonical) =>
        Assert.Equal(PairingCodes.Normalize(canonical), PairingCodes.Normalize(typed));
}
