namespace Rigging.Contracts.Mail;

/// <summary>The SMTP security choices (HomePort's names).</summary>
internal static class MailSettings
{
    public const string SecurityNone = "none";
    public const string SecurityStartTls = "starttls";
    public const string SecurityTls = "tls";
}
