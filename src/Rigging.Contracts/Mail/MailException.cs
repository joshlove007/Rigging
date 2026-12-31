namespace Rigging.Contracts.Mail;

/// <summary>What went wrong sending an email, in words safe to log and to show admins.</summary>
internal enum MailFailure
{
    NotConfigured,
    Connect,
    Timeout,
    Certificate,
    Tls,
    NoStartTls,
    Unencrypted,
    NoPassword,
    SignInRefused,
    SignInUnsupported,
    SenderRefused,
    RecipientRefused,
    MessageRefused,
    Protocol,
}

/// <summary>
/// Sending an email failed. The message is built from <see cref="Failure"/> and the server's reply code only, never
/// from the server's reply text or the message, so it can be logged, audited and shown to admins.
/// </summary>
internal sealed class MailException : Exception
{
    public MailException()
    {
    }

    public MailException(string message)
        : base(message)
    {
    }

    public MailException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    public MailException(MailFailure failure, int? code = null, Exception? innerException = null)
        : base(Describe(failure, code), innerException)
    {
        Failure = failure;
        Code = code;
    }

    public MailFailure Failure { get; } = MailFailure.Protocol;

    /// <summary>The SMTP reply code that refused, when a reply did.</summary>
    public int? Code { get; }

    private static string Describe(MailFailure failure, int? code)
    {
        var reply = code is { } value ? $" ({value.ToString(System.Globalization.CultureInfo.InvariantCulture)})" : string.Empty;
        return failure switch
        {
            MailFailure.NotConfigured => "Email isn't set up yet.",
            MailFailure.Connect => "Rigging couldn't connect to the mail server.",
            MailFailure.Timeout => "The mail server didn't answer in time.",
            MailFailure.Certificate => "The mail server's TLS certificate wasn't accepted (it must be valid for the host name).",
            MailFailure.Tls => "The TLS connection to the mail server failed. Check the port and the security setting.",
            MailFailure.NoStartTls => "The mail server doesn't offer STARTTLS. Choose TLS (usually port 465) or check the port.",
            MailFailure.Unencrypted => "Rigging doesn't send a mail password over an unencrypted connection. Choose STARTTLS or TLS.",
            MailFailure.NoPassword => "The mail password can't be read. Enter it again.",
            MailFailure.SignInRefused => $"The mail server refused the user name or password{reply}.",
            MailFailure.SignInUnsupported => "The mail server doesn't offer a sign-in method Rigging supports (PLAIN or LOGIN).",
            MailFailure.SenderRefused => $"The mail server refused the sender address{reply}.",
            MailFailure.RecipientRefused => $"The mail server refused the recipient address{reply}.",
            MailFailure.MessageRefused => $"The mail server refused the message{reply}.",
            _ => $"The mail server answered something Rigging didn't expect{reply}.",
        };
    }
}
