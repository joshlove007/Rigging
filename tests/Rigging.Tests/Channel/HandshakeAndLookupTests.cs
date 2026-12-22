using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;

namespace Rigging.Tests.Channel;

public sealed class HandshakeAndLookupTests
{
    [Fact]
    public async Task Looking_up_a_code_by_its_id_uses_the_lookup_index()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(ct);
        await using var db = new RiggingDb(new DbContextOptionsBuilder<RiggingDb>().UseSqlite(connection).Options);
        await db.Database.MigrateAsync(ct);

        // The lookup includes used codes, so the filtered unique index can't serve it; without its own index SQLite
        // would scan the table.
        var sql = PairingCodes.ById(db, "AAAA").Take(1).ToQueryString();
        await using var explain = connection.CreateCommand();
        var lines = sql.Split('\n');
        foreach (var line in lines.Where(l => l.StartsWith(".param set ", StringComparison.Ordinal)))
        {
            var parts = line[".param set ".Length..].Split(' ', 2);
            explain.Parameters.AddWithValue(parts[0], parts[1].Trim().Trim('\''));
        }

        explain.CommandText = "EXPLAIN QUERY PLAN " + string.Join('\n', lines.Where(l => !l.StartsWith('.')));
        var plan = new List<string>();
        await using (var reader = await explain.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                plan.Add(reader.GetString(reader.FieldCount - 1));
            }
        }

        Assert.Contains(plan, step => step.Contains("IX_PairingCodes_PublicId_Lookup", StringComparison.Ordinal));
        Assert.DoesNotContain(plan, step => step.StartsWith("SCAN", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_peer_key_goes_to_the_caller_only_when_the_handshake_succeeds()
    {
        using var signer = SigningKey.Create();

        var kept = Import(signer);
        var success = await AgentSocketEndpoint.HandOverOnSuccessAsync(kept, () => Task.FromResult<(string?, string?)>(("h1", "key")));
        Assert.Same(kept, success.Peer);
        Assert.False(IsDisposed(kept));
        kept.Dispose();

        var refused = Import(signer);
        var result = await AgentSocketEndpoint.HandOverOnSuccessAsync(refused, () => Task.FromResult<(string?, string?)>((null, null)));
        Assert.Null(result.Peer);
        Assert.True(IsDisposed(refused));

        foreach (var failure in new Exception[] { new TimeoutException(), new DbUpdateException("busy") })
        {
            var failed = Import(signer);
            var thrown = await Assert.ThrowsAnyAsync<Exception>(
                () => AgentSocketEndpoint.HandOverOnSuccessAsync(failed, () => Task.FromException<(string?, string?)>(failure)));
            Assert.Same(failure, thrown);
            Assert.True(IsDisposed(failed));
        }
    }

    private static PeerKey Import(SigningKey signer)
    {
        Assert.True(PeerKey.TryImport(signer.PublicKey, out var peer));
        return peer!;
    }

    private static bool IsDisposed(PeerKey peer)
    {
        try
        {
            peer.Verify([1, 2, 3], new byte[64]);
            return false;
        }
        catch (ObjectDisposedException)
        {
            return true;
        }
    }
}
