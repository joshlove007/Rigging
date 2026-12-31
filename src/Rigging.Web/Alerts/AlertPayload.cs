using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Rigging.Web.Alerts;

/// <summary>
/// What each channel sends for an alert (HomePort's <c>SecurityAlertPayload</c>). Only the alert's own fields go in. The
/// webhook body is signed with HMAC-SHA256 under the stored secret (<see cref="SignatureHeader"/>).
/// </summary>
internal static class AlertPayload
{
    public const string SignatureHeader = "X-Rigging-Signature-256";
    public const string EventHeader = "X-Rigging-Event";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>The webhook's JSON body, as UTF-8 bytes (the exact bytes the signature covers).</summary>
    public static byte[] Webhook(Alert alert) => JsonSerializer.SerializeToUtf8Bytes(new
    {
        id = alert.Id,
        @event = Alert.Key(alert.Event),
        title = alert.Title,
        text = alert.Text,
        time = alert.Time,
        tier0 = alert.Tier0,
        test = alert.Event == AlertEvent.Test,
        source = "Rigging",
    }, Json);

    /// <summary><c>sha256=</c> and the lower-case hex HMAC-SHA256 of <paramref name="body"/> under <paramref name="secret"/>.</summary>
    public static string Sign(byte[] body, string secret) =>
        "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), body));

    /// <summary>ntfy's JSON publish body (docs.ntfy.sh, "Publish as JSON"), posted to the server's root.</summary>
    public static byte[] Ntfy(Alert alert, string topic) => JsonSerializer.SerializeToUtf8Bytes(new
    {
        topic,
        title = $"Rigging: {alert.Title}",
        message = alert.Text,
        priority = alert.Event == AlertEvent.Test ? 3 : alert.Tier0 ? 5 : 4,
        tags = new[] { alert.Event == AlertEvent.Test ? "white_check_mark" : "warning" },
    }, Json);

    public static string EmailSubject(Alert alert) => $"Rigging alert: {alert.Title}";

    public static string EmailBody(Alert alert, Uri? linkBase)
    {
        var text = new StringBuilder()
            .AppendLine(alert.Text)
            .AppendLine()
            .AppendLine(CultureInfo.InvariantCulture, $"When: {alert.Time.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC");
        if (linkBase is not null)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"Audit log: {new Uri(linkBase, "settings/audit").AbsoluteUri}");
        }

        return text
            .AppendLine()
            .Append("You get this email because an admin chose you on Rigging's Alerts page.")
            .ToString();
    }

    /// <summary>The first <paramref name="max"/> characters, for anything named by a person (account or host names).</summary>
    public static string Short(string text, int max = 80) => text.Length <= max ? text : text[..max] + "…";
}
