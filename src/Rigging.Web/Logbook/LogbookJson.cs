using System.Text;
using System.Text.Json;
using System.Text.Unicode;

namespace Rigging.Web.Logbook;

/// <summary>
/// The Logbook's strict JSON (C5 §2.4), copied from HomePort's intake so Rigging holds every body to the same rules
/// before signing it: one UTF-8 object without a byte order mark, member names of 1 to 64 ASCII letters and digits
/// written without escapes and never twice, no null anywhere, only plain non-negative integers up to 2,147,483,647, no
/// lone surrogates, and objects and arrays at most 9 deep (the event and 8 levels of <c>data</c>).
/// </summary>
internal static class LogbookJson
{
    public const int NameLimit = 64;
    private const int MaxDepth = 9;

    private static readonly System.Buffers.SearchValues<byte> Alphanumerics =
        System.Buffers.SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"u8);

    private static readonly System.Buffers.SearchValues<byte> Digits = System.Buffers.SearchValues.Create("0123456789"u8);

    public static JsonDocument? Read(ReadOnlyMemory<byte> body)
    {
        var bytes = body.Span;
        if (bytes.StartsWith(Encoding.UTF8.Preamble) || !Utf8.IsValid(bytes))
        {
            return null;
        }

        try
        {
            var reader = new Utf8JsonReader(bytes, new JsonReaderOptions { MaxDepth = MaxDepth });
            var names = new Stack<HashSet<string>?>();
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return null;
            }

            do
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                        names.Push(new HashSet<string>(StringComparer.Ordinal));
                        break;
                    case JsonTokenType.StartArray:
                        names.Push(null);
                        break;
                    case JsonTokenType.EndObject or JsonTokenType.EndArray:
                        names.Pop();
                        break;
                    case JsonTokenType.PropertyName:
                        var name = reader.ValueSpan;
                        if (reader.ValueIsEscaped || name.Length is 0 or > NameLimit || name.ContainsAnyExcept(Alphanumerics) ||
                            !names.Peek()!.Add(Encoding.ASCII.GetString(name)))
                        {
                            return null;
                        }

                        break;
                    case JsonTokenType.String:
                        // Throws on a lone surrogate written with \u.
                        _ = reader.GetString();
                        break;
                    case JsonTokenType.Number:
                        var number = reader.ValueSpan;
                        if (number.ContainsAnyExcept(Digits) || (number.Length > 1 && number[0] == '0') || !reader.TryGetInt32(out _))
                        {
                            return null;
                        }

                        break;
                    case JsonTokenType.Null:
                        return null;
                }
            }
            while (reader.Read());

            return JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = MaxDepth });
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>The object's members when they're exactly <paramref name="required"/> plus any of <paramref name="optional"/>; else null.</summary>
    public static Dictionary<string, JsonElement>? Members(JsonElement value, string[] required, params string[] optional)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var members = value.EnumerateObject().ToDictionary(p => p.Name, p => p.Value, StringComparer.Ordinal);
        return required.All(members.ContainsKey) && members.Keys.All(name => required.Contains(name) || optional.Contains(name)) ? members : null;
    }

    public static string? Text(JsonElement value) => value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
