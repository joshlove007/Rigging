using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Rigging.Web.Logbook;

/// <summary>An event that passed strict parsing (C5 §2.2 to §2.4 and §8).</summary>
internal sealed record LogbookEnvelope(
    string Id, string Source, string Type, string? Subject, DateTimeOffset Time, string Severity, bool Delivered, string? Critical)
{
    public const string HeartbeatType = "io.logbook.source.heartbeat.v1";
    public const string DroppedType = "io.logbook.events.dropped.v1";
    public const string WeakenedType = "io.logbook.security.weakened.v1";
}

/// <summary>
/// Rigging's strict parser (C5 §2.4: "Rigging runs the same strict parser over every body it builds before signing it").
/// The envelope rules and the shared types are HomePort's; Rigging's own types are checked against the catalogue in
/// docs/design-events.md §4. A type it doesn't know is held to the envelope rules only.
/// </summary>
internal static partial class LogbookParser
{
    public const int BodyLimit = 16_384;

    /// <summary>The most Rigging builds, leaving room for <c>,"delivered":"source"</c> (C5 §9).</summary>
    public const int BuiltLimit = 16_352;

    public const string TimeFormat = "yyyy-MM-dd'T'HH:mm:ss.fff'Z'";

    public static string Time(DateTimeOffset time) => time.UtcDateTime.ToString(TimeFormat, CultureInfo.InvariantCulture);

    public static bool TryTime(string? text, out DateTimeOffset time)
    {
        time = default;
        if (text is not { Length: 24 } || !DateTime.TryParseExact(text, TimeFormat, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed))
        {
            return false;
        }

        time = new DateTimeOffset(parsed, TimeSpan.Zero);
        return true;
    }

    /// <summary>The event, when the body passes every rule for a sender of <paramref name="kind"/>; else null.</summary>
    public static LogbookEnvelope? Parse(ReadOnlyMemory<byte> body, string kind)
    {
        if (body.Length > BodyLimit)
        {
            return null;
        }

        using var document = LogbookJson.Read(body);
        if (document is null ||
            LogbookJson.Members(document.RootElement, ["specversion", "id", "source", "type", "time", "datacontenttype", "severity", "data"],
                "subject", "delivered", "critical") is not { } members ||
            LogbookJson.Text(members["specversion"]) != "1.0" ||
            LogbookJson.Text(members["datacontenttype"]) != "application/json" ||
            LogbookJson.Text(members["id"]) is not { } id || !IdForm().IsMatch(id) ||
            LogbookJson.Text(members["source"]) is not { } source || !SourceForm().IsMatch(source) ||
            LogbookJson.Text(members["type"]) is not { } type || TypeForm().Match(type) is not { Success: true } typed ||
            (typed.Groups["namespace"].Value != kind && typed.Groups["namespace"].Value != "logbook") ||
            !TryTime(LogbookJson.Text(members["time"]), out var time) ||
            LogbookJson.Text(members["severity"]) is not ("info" or "warning" or "alert") ||
            members["data"].ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var severity = members["severity"].GetString()!;
        string? subject = null;
        if (members.TryGetValue("subject", out var subjectValue) &&
            ((subject = LogbookJson.Text(subjectValue)) is null || !SubjectForm().IsMatch(subject)))
        {
            return null;
        }

        var delivered = false;
        if (members.TryGetValue("delivered", out var deliveredValue))
        {
            if (LogbookJson.Text(deliveredValue) != "source")
            {
                return null;
            }

            delivered = true;
        }

        string? critical = null;
        if (members.TryGetValue("critical", out var criticalValue) &&
            ((critical = LogbookJson.Text(criticalValue)) is not ("integration" or "tier0") || severity != "alert"))
        {
            return null;
        }

        var parsed = new LogbookEnvelope(id, source, type, subject, time, severity, delivered, critical);
        return LogbookCatalogue.Check(parsed, members["data"]) ? parsed : null;
    }

    /// <summary>
    /// C5 §2.5's character rules: no control, format, private-use or surrogate characters, no line or paragraph
    /// separators, and no space but U+0020, which can't be first or last.
    /// </summary>
    public static bool IsPlain(string text) =>
        !text.StartsWith(' ') && !text.EndsWith(' ') && !text.EnumerateRunes().Any(rune => rune.Value != ' ' && IsHidden(rune));

    internal static bool IsHidden(Rune rune) => Rune.GetUnicodeCategory(rune) is
        UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.PrivateUse or UnicodeCategory.Surrogate
        or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator or UnicodeCategory.SpaceSeparator;

    /// <summary>C5 §2.6: a path HomePort will link to, after the source's address.</summary>
    public static bool IsLink(string link) =>
        link.Length is >= 1 and <= 256 && link[0] == '/' && !link.Contains("//", StringComparison.Ordinal)
        && link.All(c => c is >= '!' and <= '~' && c is not ('\\' or ':'));

    [GeneratedRegex("^[0-9a-f]{32}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex IdForm();

    [GeneratedRegex("^[a-z]{1,16}://[0-9a-f]{32}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex SourceForm();

    [GeneratedRegex("^io\\.(?<namespace>[a-z]{1,16})\\.[a-z]{1,32}\\.[a-z]{1,32}\\.v[1-9][0-9]{0,8}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex TypeForm();

    [GeneratedRegex("^[a-z0-9/._-]{1,256}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex SubjectForm();
}
