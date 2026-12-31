namespace Rigging.Web.Auth;

/// <summary>
/// What the sign-in pages say. The password step has one message for every failure, so it doesn't tell anyone which
/// accounts exist. The steps after it only open for someone who got the password right, so they say which part to check.
/// </summary>
internal static class SignInMessages
{
    public const string Failed = "That didn't work.";

    public const string WrongEnrollmentCode =
        "That enrollment code didn't work. It works once and lasts 24 hours; an admin can make a new one with admin reset-totp.";

    public const string WrongSetupCode =
        "That code didn't match. Check that the time on your phone is right and try the next code. If it keeps failing, start over.";

    public const string WrongCode =
        "That code didn't work. Check that the time on your phone is right and try the next code, or use a recovery code.";

    public const string TooMany = "Too many attempts. Please wait a few minutes and try again.";
}
