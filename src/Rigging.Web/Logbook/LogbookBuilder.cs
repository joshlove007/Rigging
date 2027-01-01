using System.Security.Cryptography;
using System.Text.Json;
using Rigging.Contracts;

namespace Rigging.Web.Logbook;

/// <summary>An event to be sent: what it says, before it has an id, a source and a body.</summary>
/// <param name="Data">
/// The members of <c>data</c>, in order: strings, ints, bools, lists of strings and nested objects only. A null value is left out
/// (the contract has no <c>null</c>).
/// </param>
internal sealed record LogbookDraft(
    string Type, string Severity, string? Subject, IReadOnlyList<(string Name, object? Value)> Data)
{
    /// <summary>A draft of one of Rigging's A or B types: an alert with that type's <c>critical</c> value.</summary>
    public static LogbookDraft Important(string type, string? subject, params (string Name, object? Value)[] data) =>
        new(type, "alert", subject, data);

    public string? Critical => LogbookCatalogue.Critical.GetValueOrDefault(Type);
}

/// <summary>A built body and what's in it.</summary>
internal sealed record LogbookBody(string Id, byte[] Bytes);

/// <summary>Builds the exact bytes of one event and holds them to the strict parser before anyone signs them.</summary>
internal static class LogbookBuilder
{
    /// <summary>Null when the draft doesn't make a valid body: a bug in Rigging, which the caller counts as a loss.</summary>
    public static LogbookBody? Build(LogbookDraft draft, string source, DateTimeOffset time)
    {
        var id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteString("specversion", "1.0");
            json.WriteString("id", id);
            json.WriteString("source", source);
            json.WriteString("type", draft.Type);
            if (draft.Subject is not null)
            {
                json.WriteString("subject", draft.Subject);
            }

            json.WriteString("time", LogbookParser.Time(time));
            json.WriteString("datacontenttype", "application/json");
            json.WriteString("severity", draft.Severity);
            if (draft.Critical is { } critical)
            {
                json.WriteString("critical", critical);
            }

            json.WritePropertyName("data");
            Write(json, draft.Data);
            json.WriteEndObject();
        }

        var bytes = buffer.ToArray();
        return bytes.Length <= LogbookParser.BuiltLimit && LogbookParser.Parse(bytes, "rigging") is not null ? new(id, bytes) : null;
    }

    private static void Write(Utf8JsonWriter json, IReadOnlyList<(string Name, object? Value)> members)
    {
        json.WriteStartObject();
        foreach (var (name, value) in members)
        {
            switch (value)
            {
                case null:
                    break;
                case string text:
                    json.WriteString(name, text);
                    break;
                case bool flag:
                    json.WriteBoolean(name, flag);
                    break;
                case int number:
                    json.WriteNumber(name, number);
                    break;
                case IReadOnlyList<string> list:
                    json.WriteStartArray(name);
                    foreach (var item in list)
                    {
                        json.WriteStringValue(item);
                    }

                    json.WriteEndArray();
                    break;
                case IReadOnlyList<(string Name, object? Value)> nested:
                    json.WritePropertyName(name);
                    Write(json, nested);
                    break;
                default:
                    throw new InvalidOperationException($"A Logbook event can't hold a {value.GetType().Name}.");
            }
        }

        json.WriteEndObject();
    }

    /// <summary>
    /// A name Rigging owns (a host, an admin, a provider) as C5 §2.5 wants it: 1 to 64 code points of visible text.
    /// Names never hold secrets; one that looks like a credential anyway isn't sent. Data members that hold names are
    /// required, so one with nothing left reads "unknown".
    /// </summary>
    public static string Name(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "unknown";
        }

        var text = new System.Text.StringBuilder();
        Span<char> units = stackalloc char[2];
        // EnumerateRunes turns a lone surrogate into U+FFFD, so the result always encodes.
        foreach (var rune in value.EnumerateRunes())
        {
            if (rune.Value != ' ' && LogbookParser.IsHidden(rune))
            {
                continue;
            }

            if (text.Length == 0 && rune.Value == ' ')
            {
                continue;
            }

            text.Append(units[..rune.EncodeToUtf16(units)]);
        }

        // Checked as given and as cleaned (a hidden character can split a token shape), and before cutting, which could
        // leave a half credential that no longer looks like one.
        var clean = text.ToString();
        if (LabelPolicy.LooksLikeCredential(value) || LabelPolicy.LooksLikeCredential(clean))
        {
            return "hidden";
        }

        var length = 0;
        foreach (var rune in clean.EnumerateRunes().Take(64))
        {
            length += rune.Utf16SequenceLength;
        }

        clean = clean[..length].TrimEnd(' ');
        return clean.Length == 0 ? "unknown" : clean;
    }
}
