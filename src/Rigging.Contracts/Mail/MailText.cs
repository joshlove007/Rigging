using System.Globalization;
using System.Text;

namespace Rigging.Contracts.Mail;

/// <summary>
/// The email itself (RFC 5322): headers, then the text as UTF-8 in base64, which never has a line starting with a dot
/// and is never too long, so it needs no further escaping for SMTP. Names and subjects that aren't plain ASCII are
/// encoded words (RFC 2047). Line breaks are stripped from every header value.
/// </summary>
internal static class MailText
{
    private static readonly System.Buffers.SearchValues<char> PhraseSpecials = System.Buffers.SearchValues.Create("()<>[]:;@\\,.\"");

    public static string Build(string fromAddress, string fromName, OutgoingMail mail, DateTimeOffset now)
    {
        var domain = fromAddress[(fromAddress.LastIndexOf('@') + 1)..];
        var name = Clean(fromName);
        var text = new StringBuilder()
            .Append("Date: ").Append(now.ToUniversalTime().ToString("ddd, dd MMM yyyy HH:mm:ss '+0000'", CultureInfo.InvariantCulture)).Append("\r\n")
            .Append("From: ").Append(name.Length == 0 ? string.Empty : Header(name, phrase: true) + " ").Append('<').Append(fromAddress).Append(">\r\n")
            .Append("To: <").Append(mail.To).Append(">\r\n")
            .Append("Subject: ").Append(Header(Clean(mail.Subject), phrase: false)).Append("\r\n")
            .Append("Message-ID: <").Append(Guid.NewGuid().ToString("N")).Append('@').Append(domain).Append(">\r\n")
            .Append("MIME-Version: 1.0\r\n")
            .Append("Content-Type: text/plain; charset=utf-8\r\n")
            .Append("Content-Transfer-Encoding: base64\r\n")
            .Append("Auto-Submitted: auto-generated\r\n")
            .Append("\r\n");
        var body = Convert.ToBase64String(Encoding.UTF8.GetBytes(mail.Body.ReplaceLineEndings("\r\n")));
        for (var i = 0; i < body.Length; i += 76)
        {
            text.Append(body.AsSpan(i, Math.Min(76, body.Length - i))).Append("\r\n");
        }

        return text.ToString().TrimEnd('\r', '\n');
    }

    /// <summary>
    /// Printable ASCII as it is, anything else as UTF-8 encoded words of at most 75 characters. A display name
    /// (<paramref name="phrase"/>) with characters that would need quoting is encoded too.
    /// </summary>
    private static string Header(string value, bool phrase)
    {
        if (value.All(c => c is >= ' ' and < (char)127) && !(phrase && value.AsSpan().IndexOfAny(PhraseSpecials) >= 0))
        {
            return value;
        }

        var words = new List<string>();
        var chunk = new StringBuilder();
        var bytes = 0;
        Span<char> utf16 = stackalloc char[2];
        foreach (var rune in value.EnumerateRunes())
        {
            if (bytes + rune.Utf8SequenceLength > 45)
            {
                words.Add(Word(chunk.ToString()));
                chunk.Clear();
                bytes = 0;
            }

            chunk.Append(utf16[..rune.EncodeToUtf16(utf16)]);
            bytes += rune.Utf8SequenceLength;
        }

        if (chunk.Length > 0)
        {
            words.Add(Word(chunk.ToString()));
        }

        return string.Join("\r\n ", words);
    }

    private static string Word(string text) => $"=?utf-8?B?{Convert.ToBase64String(Encoding.UTF8.GetBytes(text))}?=";

    private static string Clean(string value) =>
        new(value.Where(c => !char.IsControl(c)).ToArray());
}
