using System.Buffers;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Text;
using System.Text.Json;

namespace Rigging.Contracts.Channel;

/// <summary>Builds, signs, reads and checks channel messages.</summary>
public static class ChannelMessages
{
    public const int Version = 1;
    private const int MaxIdLength = 64;
    private static readonly byte[] Domain = "rigging/channel/v1\n"u8.ToArray();
    private static readonly JsonDocumentOptions ParseOptions = new() { MaxDepth = 64 };

    /// <summary>Signs a new message with a fresh nonce and the current time.</summary>
    public static ChannelEnvelope Create(
        SigningKey key, string hostId, string kind, string id, string? op, JsonElement body, DateTimeOffset now)
    {
        var unsigned = new ChannelEnvelope(
            Version, hostId, kind, id, op, Canonical(body), now.ToUnixTimeMilliseconds(), ChannelRandom.Nonce(), "");
        return unsigned with { Sig = Base64Url.EncodeToString(key.Sign(CanonicalBytes(unsigned))) };
    }

    /// <summary>Signs a new message whose body is <paramref name="body"/> serialized with <see cref="RiggingJson"/>.</summary>
    public static ChannelEnvelope Create<TBody>(
        SigningKey key, string hostId, string kind, string id, string? op, TBody body, DateTimeOffset now) =>
        Create(key, hostId, kind, id, op, JsonSerializer.SerializeToElement(body, RiggingJson.Options), now);

    /// <summary>
    /// The bytes the signature covers: a domain tag, then every field in a fixed order, each length-prefixed (32-bit
    /// big-endian; -1 for an absent op), with ts as a 64-bit big-endian integer. The body is its compact JSON as
    /// <see cref="Utf8JsonWriter"/> writes it, which both sides recompute from the parsed body, so whitespace or
    /// escaping on the wire can't change what was signed.
    /// </summary>
    public static byte[] CanonicalBytes(ChannelEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        var buffer = new ArrayBufferWriter<byte>();
        buffer.Write(Domain);
        WriteInt32(buffer, envelope.V);
        WriteString(buffer, envelope.HostId);
        WriteString(buffer, envelope.Kind);
        WriteString(buffer, envelope.Id);
        WriteString(buffer, envelope.Op);
        BinaryPrimitives.WriteInt64BigEndian(buffer.GetSpan(8), envelope.Ts);
        buffer.Advance(8);
        WriteString(buffer, envelope.Nonce);
        var body = BodyBytes(envelope.Body);
        WriteInt32(buffer, body.Length);
        buffer.Write(body);
        return buffer.WrittenSpan.ToArray();
    }

    /// <summary>Checks the signature only. Use <see cref="Check"/> for everything a receiver must check.</summary>
    public static bool Verify(ChannelEnvelope envelope, PeerKey peer)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(peer);
        Span<byte> sig = stackalloc byte[66];
        if (!Base64Url.TryDecodeFromChars(envelope.Sig, sig, out var length) || length != 64)
        {
            return false;
        }

        byte[] canonical;
        try
        {
            canonical = CanonicalBytes(envelope);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            // Text that can't be written back as UTF-8, such as a lone surrogate escape ("\ud800"), was never signed.
            return false;
        }

        return peer.Verify(canonical, sig[..64]);
    }

    /// <summary>
    /// Everything a receiver checks: version, host id, signature by the pinned key, then time and nonce. Returns
    /// null when the message is good, or a short reason. The nonce is only remembered once the signature holds, so
    /// unsigned junk can't fill the replay guard.
    /// </summary>
    public static string? Check(ChannelEnvelope envelope, PeerKey peer, string expectedHostId, ReplayGuard guard)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(guard);
        if (envelope.V != Version)
        {
            return "bad-version";
        }

        if (!string.Equals(envelope.HostId, expectedHostId, StringComparison.Ordinal))
        {
            return "wrong-host";
        }

        if (!Verify(envelope, peer))
        {
            return "bad-signature";
        }

        return guard.TryAccept(envelope.HostId, envelope.Ts, envelope.Nonce);
    }

    public static byte[] Serialize(ChannelEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteNumber("v", envelope.V);
            writer.WriteString("hostId", envelope.HostId);
            writer.WriteString("kind", envelope.Kind);
            writer.WriteString("id", envelope.Id);
            if (envelope.Op is not null)
            {
                writer.WriteString("op", envelope.Op);
            }

            writer.WritePropertyName("body");
            writer.WriteRawValue(BodyBytes(envelope.Body), skipInputValidation: true);
            writer.WriteNumber("ts", envelope.Ts);
            writer.WriteString("nonce", envelope.Nonce);
            writer.WriteString("sig", envelope.Sig);
            writer.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    /// <summary>
    /// Reads a message strictly: an object with exactly the known fields, each once, of the right type and size.
    /// Returns null for anything else; the signature isn't checked here.
    /// </summary>
    public static ChannelEnvelope? TryParse(ReadOnlyMemory<byte> utf8)
    {
        try
        {
            using var document = JsonDocument.Parse(utf8, ParseOptions);
            return FromElement(document.RootElement);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException)
        {
            // InvalidOperationException: a string with a lone surrogate escape ("\ud800") that can't be read as text.
            return null;
        }
    }

    /// <summary>Reads a body as <typeparamref name="T"/>, or null when it doesn't fit.</summary>
    public static T? ReadBody<T>(JsonElement body)
    {
        try
        {
            return body.Deserialize<T>(RiggingJson.Options);
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or ArgumentException or InvalidOperationException)
        {
            return default;
        }
    }

    private static ChannelEnvelope? FromElement(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        int? v = null;
        long? ts = null;
        string? hostId = null, kind = null, id = null, op = null, nonce = null, sig = null;
        JsonElement? body = null;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in root.EnumerateObject())
        {
            if (!seen.Add(property.Name))
            {
                return null;
            }

            var value = property.Value;
            switch (property.Name)
            {
                case "v" when value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var version):
                    v = version;
                    break;
                case "ts" when value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var time):
                    ts = time;
                    break;
                case "hostId" when IsShortString(value):
                    hostId = value.GetString();
                    break;
                case "kind" when IsShortString(value) && ChannelKinds.IsKnown(value.GetString()!):
                    kind = value.GetString();
                    break;
                case "id" when IsShortString(value):
                    id = value.GetString();
                    break;
                case "op" when IsShortString(value):
                    op = value.GetString();
                    break;
                case "nonce" when IsNonce(value):
                    nonce = value.GetString();
                    break;
                case "sig" when value.ValueKind == JsonValueKind.String && value.GetString()!.Length == 86:
                    sig = value.GetString();
                    break;
                case "body":
                    body = value.Clone();
                    BodyBytes(body.Value); // throws for a body that can't be canonicalised, so it's refused here
                    break;
                default:
                    return null;
            }
        }

        if (v is null || ts is null || hostId is null || kind is null || id is null || nonce is null || sig is null || body is null)
        {
            return null;
        }

        return new ChannelEnvelope(v.Value, hostId, kind, id, op, body.Value, ts.Value, nonce, sig);
    }

    private static bool IsShortString(JsonElement value) =>
        value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 and <= MaxIdLength };

    private static bool IsNonce(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.String || value.GetString() is not { Length: 22 } text)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[17];
        return Base64Url.TryDecodeFromChars(text, bytes, out var length) && length == 16;
    }

    private static JsonElement Canonical(JsonElement body)
    {
        if (body.ValueKind != JsonValueKind.Undefined)
        {
            return body;
        }

        using var empty = JsonDocument.Parse("{}");
        return empty.RootElement.Clone();
    }

    private static byte[] BodyBytes(JsonElement body)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            body.WriteTo(writer);
        }

        return buffer.WrittenSpan.ToArray();
    }

    private static void WriteInt32(ArrayBufferWriter<byte> buffer, int value)
    {
        BinaryPrimitives.WriteInt32BigEndian(buffer.GetSpan(4), value);
        buffer.Advance(4);
    }

    private static void WriteString(ArrayBufferWriter<byte> buffer, string? value)
    {
        if (value is null)
        {
            WriteInt32(buffer, -1);
            return;
        }

        var bytes = Encoding.UTF8.GetBytes(value);
        WriteInt32(buffer, bytes.Length);
        buffer.Write(bytes);
    }
}
