using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;

namespace Rigging.Web.Auth;

/// <summary>
/// A short-lived, encrypted note of the session a page was shown to, put in a link that starts a provider round trip
/// ("Link my account", a step-up), so another site can't start one in someone's browser for their session.
/// </summary>
internal static class SessionIntents
{
    public static string Make(IDataProtectionProvider protection, string purpose, string sessionId, TimeSpan lifetime) =>
        protection.CreateProtector(purpose).ToTimeLimitedDataProtector().Protect(sessionId, lifetime);

    public static bool Matches(IDataProtectionProvider protection, string purpose, string intent, string? sessionId)
    {
        try
        {
            return sessionId is not null && protection.CreateProtector(purpose).ToTimeLimitedDataProtector().Unprotect(intent) == sessionId;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
