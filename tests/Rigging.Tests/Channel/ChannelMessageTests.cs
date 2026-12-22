using System.Text;
using System.Text.Json;
using Rigging.Contracts.Channel;

namespace Rigging.Tests.Channel;

public sealed class ChannelMessageTests : IDisposable
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };
    private readonly SigningKey _key = SigningKey.Create();
    private readonly PeerKey _peer;

    public ChannelMessageTests() => Assert.True(PeerKey.TryImport(_key.PublicKey, out _peer!));

    public void Dispose()
    {
        _key.Dispose();
        _peer.Dispose();
    }

    private ChannelEnvelope Sample(DateTimeOffset? at = null) => ChannelMessages.Create(
        _key, "host1", ChannelKinds.Request, "req1", "inventory.get", Json("""{"idOrName":"sonarr","n":1.50}"""),
        at ?? DateTimeOffset.UtcNow);

    [Fact]
    public void A_signed_message_survives_the_wire_even_when_reformatted()
    {
        var wire = Encoding.UTF8.GetString(ChannelMessages.Serialize(Sample()));
        using var document = JsonDocument.Parse(wire);
        var reformatted = JsonSerializer.Serialize(document.RootElement, Indented);

        var parsed = ChannelMessages.TryParse(Encoding.UTF8.GetBytes(reformatted));

        Assert.NotNull(parsed);
        Assert.True(ChannelMessages.Verify(parsed, _peer));
    }

    [Theory]
    [InlineData("v")]
    [InlineData("hostId")]
    [InlineData("kind")]
    [InlineData("id")]
    [InlineData("op")]
    [InlineData("opRemoved")]
    [InlineData("body")]
    [InlineData("ts")]
    [InlineData("nonce")]
    [InlineData("sig")]
    public void Changing_any_field_breaks_the_signature(string field)
    {
        var good = Sample();
        var tampered = field switch
        {
            "v" => good with { V = 2 },
            "hostId" => good with { HostId = "host2" },
            "kind" => good with { Kind = ChannelKinds.Response },
            "id" => good with { Id = "req2" },
            "op" => good with { Op = "inventory.list" },
            "opRemoved" => good with { Op = null },
            "body" => good with { Body = Json("""{"idOrName":"radarr","n":1.50}""") },
            "ts" => good with { Ts = good.Ts + 1 },
            "nonce" => good with { Nonce = ChannelRandom.Nonce() },
            _ => good with { Sig = (good.Sig[0] == 'A' ? "B" : "A") + good.Sig[1..] },
        };

        Assert.True(ChannelMessages.Verify(good, _peer));
        Assert.False(ChannelMessages.Verify(tampered, _peer));
    }

    [Fact]
    public void A_body_changed_on_the_wire_is_rejected()
    {
        var wire = Encoding.UTF8.GetString(ChannelMessages.Serialize(Sample()));
        Assert.Contains("sonarr", wire, StringComparison.Ordinal);

        var parsed = ChannelMessages.TryParse(Encoding.UTF8.GetBytes(wire.Replace("sonarr", "sonars", StringComparison.Ordinal)));

        Assert.NotNull(parsed);
        Assert.False(ChannelMessages.Verify(parsed, _peer));
    }

    [Fact]
    public void A_message_signed_by_another_key_is_rejected()
    {
        using var other = SigningKey.Create();
        var forged = ChannelMessages.Create(other, "host1", ChannelKinds.Hello, "h", null, Json("{}"), DateTimeOffset.UtcNow);

        Assert.Equal("bad-signature", ChannelMessages.Check(forged, _peer, "host1", new ReplayGuard(TimeProvider.System)));
    }

    [Fact]
    public void A_message_for_another_host_is_rejected() =>
        Assert.Equal("wrong-host", ChannelMessages.Check(Sample(), _peer, "host2", new ReplayGuard(TimeProvider.System)));

    [Fact]
    public void The_same_message_twice_is_a_replay()
    {
        var guard = new ReplayGuard(TimeProvider.System);
        var message = Sample();

        Assert.Null(ChannelMessages.Check(message, _peer, "host1", guard));
        Assert.Equal("replayed", ChannelMessages.Check(message, _peer, "host1", guard));
    }

    [Theory]
    [InlineData(-3)]
    [InlineData(3)]
    public void Messages_more_than_two_minutes_off_are_rejected(int minutes)
    {
        var message = Sample(DateTimeOffset.UtcNow.AddMinutes(minutes));

        Assert.Equal("stale", ChannelMessages.Check(message, _peer, "host1", new ReplayGuard(TimeProvider.System)));
    }

    [Fact]
    public void The_replay_guard_has_a_quota_per_host_and_forgets_old_nonces()
    {
        var time = new ManualTime();
        var guard = new ReplayGuard(time, capacityPerScope: 2);
        var ts = time.GetUtcNow().ToUnixTimeMilliseconds();

        Assert.Null(guard.TryAccept("noisy", ts, "a"));
        Assert.Null(guard.TryAccept("noisy", ts, "b"));
        Assert.Equal("busy", guard.TryAccept("noisy", ts, "c"));
        Assert.Null(guard.TryAccept("quiet", ts, "a"));
        Assert.Null(guard.TryAccept("quiet", ts, "b"));

        time.Advance(TimeSpan.FromMinutes(5));
        Assert.Null(guard.TryAccept("noisy", time.GetUtcNow().ToUnixTimeMilliseconds(), "c"));
    }

    [Theory]
    [InlineData("\"hostId\":\"host1\"", "\"hostId\":\"\\ud800\"")]
    [InlineData("\"idOrName\":\"sonarr\"", "\"idOrName\":\"\\ud800\"")]
    [InlineData("\"idOrName\":\"sonarr\"", "\"\\udfff\":\"sonarr\"")]
    public void Lone_surrogate_escapes_are_refused_without_throwing(string find, string replace)
    {
        var wire = Encoding.UTF8.GetString(ChannelMessages.Serialize(Sample()));
        Assert.Contains(find, wire, StringComparison.Ordinal);

        Assert.Null(ChannelMessages.TryParse(Encoding.UTF8.GetBytes(wire.Replace(find, replace, StringComparison.Ordinal))));
    }

    [Fact]
    public void A_body_that_cannot_be_canonicalised_fails_verification_without_throwing()
    {
        var bad = Sample() with { Body = Json("""{"idOrName":"\ud800"}""") };

        Assert.False(ChannelMessages.Verify(bad, _peer));
        Assert.Equal("bad-signature", ChannelMessages.Check(bad, _peer, "host1", new ReplayGuard(TimeProvider.System)));
        Assert.Null(ChannelMessages.ReadBody<InventoryGetArgs>(bad.Body));
    }

    [Theory]
    [InlineData("""{"v":1}""")]
    [InlineData("""[]""")]
    [InlineData("not json")]
    public void Malformed_messages_are_not_parsed(string text) =>
        Assert.Null(ChannelMessages.TryParse(Encoding.UTF8.GetBytes(text)));

    [Fact]
    public void Unknown_or_duplicate_fields_are_not_parsed()
    {
        var wire = Encoding.UTF8.GetString(ChannelMessages.Serialize(Sample()));

        Assert.Null(ChannelMessages.TryParse(Encoding.UTF8.GetBytes(wire.Replace("{\"v\":1,", "{\"v\":1,\"extra\":1,", StringComparison.Ordinal))));
        Assert.Null(ChannelMessages.TryParse(Encoding.UTF8.GetBytes(wire.Replace("{\"v\":1,", "{\"v\":1,\"v\":1,", StringComparison.Ordinal))));
    }

    internal static JsonElement Json(string text)
    {
        using var document = JsonDocument.Parse(text);
        return document.RootElement.Clone();
    }
}
