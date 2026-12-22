namespace Rigging.Web.Auth;

/// <summary>What the sign-in pages say. One message for every failure, so they don't tell anyone which accounts exist.</summary>
internal static class SignInMessages
{
    public const string Failed = "That didn't work.";
    public const string TooMany = "Too many attempts. Please wait a few minutes and try again.";
}
