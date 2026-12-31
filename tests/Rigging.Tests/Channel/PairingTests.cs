using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;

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

        Assert.Matches("^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$", code.Code);
        Assert.StartsWith(
            "sudo docker pull joshlove007/rigging-agent && ", code.Command, StringComparison.Ordinal);
        Assert.Contains("else sudo install -d -o 1654 -m 700 /var/lib/rigging-agent && {", code.Command, StringComparison.Ordinal);
        Assert.Contains(
            $"-v /var/lib/rigging-agent:/state -e RIGGING_HOST_ADDRESS=", code.Command, StringComparison.Ordinal);
        Assert.EndsWith(
            $"joshlove007/rigging-agent run --url 'https://rigging.example.com' --code {code.Code} && sudo docker logs -f rigging-agent; }}; fi",
            code.Command, StringComparison.Ordinal);
        var stored = await AgentTestHost.WithDbAsync(app, db => db.PairingCodes.SingleAsync());
        var bare = code.Code.Replace("-", "", StringComparison.Ordinal);
        var (id, secret) = (bare[..4], bare[4..]);
        Assert.Equal(id, stored.PublicId);
        Assert.Equal(PairingCodes.SecretHash(secret), stored.CodeHash);
        Assert.DoesNotContain(secret, stored.CodeHash, StringComparison.OrdinalIgnoreCase);
        var audit = await AgentTestHost.WithDbAsync(app, db => db.Audit.ToListAsync());
        Assert.DoesNotContain(audit, a => (a.Details ?? "").Contains(secret, StringComparison.OrdinalIgnoreCase));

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
    public async Task Junk_with_unknown_ids_burns_no_codes()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var code = await AgentTestHost.NewCodeAsync(app);
        var http = app.CreateClient();
        var unknownId = code.Code.StartsWith("ZZZZ", StringComparison.Ordinal) ? "YYYY" : "ZZZZ";

        foreach (var junk in new[] { $"{unknownId}-ZZZZ-ZZZZ", "ZZZZ-ZZZZ", "not a code", "" })
        {
            for (var i = 0; i < PairingCodes.MaxFailedAttempts * 2; i++)
            {
                using var wrong = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(junk));
                Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
            }
        }

        Assert.Equal(0, (await AgentTestHost.WithDbAsync(app, db => db.PairingCodes.SingleAsync())).FailedAttempts);
        using var right = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(code.Code));
        Assert.Equal(HttpStatusCode.OK, right.StatusCode);
    }

    [Fact]
    public async Task Wrong_secrets_burn_only_the_code_their_id_names()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var target = await AgentTestHost.NewCodeAsync(app, "nas");
        var other = await AgentTestHost.NewCodeAsync(app, "pi");
        var http = app.CreateClient();
        var id = target.Code[..4];
        var wrongSecret = target.Code[5..] == "ZZZZ-ZZZZ" ? "YYYY-YYYY" : "ZZZZ-ZZZZ";

        for (var i = 0; i < PairingCodes.MaxFailedAttempts; i++)
        {
            using var wrong = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest($"{id}-{wrongSecret}"));
            Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
            Assert.Contains("invalid-code", await wrong.Content.ReadAsStringAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
        }

        using var burned = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(target.Code));
        using var untouched = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(other.Code));

        Assert.Equal(HttpStatusCode.BadRequest, burned.StatusCode);
        Assert.Equal(HttpStatusCode.OK, untouched.StatusCode);
        Assert.Equal("pi", (await AgentTestHost.WithDbAsync(app, db => db.Hosts.SingleAsync())).Name);
        var refusals = await AgentTestHost.WithDbAsync(app, db => db.Audit.Where(a => a.Action == "pairing.refused").OrderBy(a => a.Id).ToListAsync());
        Assert.Equal(PairingCodes.MaxFailedAttempts + 1, refusals.Count);
        Assert.All(refusals.SkipLast(1), r => Assert.StartsWith("wrong-secret (host nas)", r.Details, StringComparison.Ordinal));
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
            using var allowed = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest("ZZZZ-ZZZZ-ZZZZ"));
            Assert.Equal(HttpStatusCode.BadRequest, allowed.StatusCode);
        }

        using var limited = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest("ZZZZ-ZZZZ-ZZZZ"));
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

    [Fact]
    public async Task A_clashing_id_is_retried_and_the_older_code_still_works()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var codes = app.Services.GetRequiredService<PairingCodes>();
        var http = app.CreateClient();

        // The second code is offered the first one's id (as if both were made at the same moment) and then a new one.
        var offered = new Queue<string>(["AAAA", "AAAA", "BBBB"]);
        codes.NewPublicId = offered.Dequeue;
        var first = await AgentTestHost.NewCodeAsync(app, "nas");
        var second = await AgentTestHost.NewCodeAsync(app, "pi");

        Assert.StartsWith("AAAA-", first.Code, StringComparison.Ordinal);
        Assert.StartsWith("BBBB-", second.Code, StringComparison.Ordinal);
        using var a = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(first.Code));
        using var b = await AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(second.Code));
        Assert.Equal(HttpStatusCode.OK, a.StatusCode);
        Assert.Equal(HttpStatusCode.OK, b.StatusCode);
    }

    [Fact]
    public async Task The_database_refuses_two_unused_codes_with_one_id_but_allows_reuse_after_use()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var now = DateTimeOffset.UtcNow;
        PairingCode Code(string hash, DateTimeOffset? usedAt = null) => new()
        {
            PublicId = "CCCC", CodeHash = hash, HostName = "nas", CreatedAt = now, ExpiresAt = now.AddMinutes(10), UsedAt = usedAt,
        };

        await AgentTestHost.WithDbAsync(app, async db =>
        {
            db.PairingCodes.AddRange(Code("used", usedAt: now), Code("live"));
            return await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        });

        await Assert.ThrowsAsync<DbUpdateException>(() => AgentTestHost.WithDbAsync(app, async db =>
        {
            db.PairingCodes.Add(Code("clash"));
            return await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        }));
    }

    [Fact]
    public async Task Ids_of_codes_left_unused_a_day_past_expiry_are_freed()
    {
        await using var factory = new RiggingFactory();
        var time = new ManualTime();
        var app = AgentTestHost.Create(factory, time);
        var old = await AgentTestHost.NewCodeAsync(app, "nas");

        time.Advance(TimeSpan.FromDays(2));
        await AgentTestHost.NewCodeAsync(app, "pi");

        var codes = await AgentTestHost.WithDbAsync(app, db => db.PairingCodes.AsNoTracking().OrderBy(c => c.Id).ToListAsync());
        Assert.Null(codes[0].PublicId);
        Assert.NotNull(codes[1].PublicId);

        // The old code is then unknown rather than reported as expired, and no host is made.
        using var response = await AgentTestHost.PairAsync(app.CreateClient(), AgentTestHost.NewRequest(old.Code));
        Assert.Contains("invalid-code", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("7kq2-k7qx-m2pd", "7KQ2 K7QX M2PD")]
    [InlineData("7KQ2K7QXM2PD", "7KQ2-K7QX-M2PD")]
    [InlineData("O1IL-0000-0000", "0111-0000-0000")]
    public void Codes_are_read_case_insensitively_with_lookalikes_mapped(string typed, string canonical)
    {
        Assert.NotNull(PairingCodes.Split(typed));
        Assert.Equal(PairingCodes.Split(canonical), PairingCodes.Split(typed));
    }

    [Theory]
    [InlineData("K7QX-M2PD")]
    [InlineData("7KQ2-K7QX-M2PD-0")]
    [InlineData("7KQ2-K7QX-M2PU")]
    public void Malformed_codes_are_not_read(string typed) => Assert.Null(PairingCodes.Split(typed));
}
