namespace Rigging.Web.Auth;

/// <summary>
/// What a token exchange after a <c>prompt=none</c> renewal returned. <paramref name="Status"/> is the HTTP status (null
/// for a transport failure or timeout); <paramref name="OAuthError"/> the <c>error</c> in an OAuth error body. For a
/// successful exchange: whether the ID token passed the profile's §2.2 checks, its <c>sub</c>, its groups, and whether
/// it proves a second factor.
/// </summary>
internal sealed record TokenExchange(
    int? Status,
    string? OAuthError = null,
    bool IdTokenValid = false,
    string? Subject = null,
    GroupList? Groups = null,
    bool SecondFactorProven = false,
    string? ProviderSid = null,
    string? IdToken = null,
    string? Issuer = null)
{
    public override string ToString() => $"TokenExchange {{ Status = {Status}, OAuthError = {OAuthError}, Subject = {Subject} }}";
}

/// <summary>
/// The <c>prompt=none</c> renewal contract of the OwnWaters sign-in profile 1.1 §2.7, as R3 implements it. Rigging sends
/// <c>prompt=none</c>, <c>id_token_hint</c> (the last ID token for this person) and the provider's <c>acr_values</c>, and
/// maps every answer to a <see cref="RenewalResult"/>: only <c>access_denied</c> from a provider that declares it follows
/// rules 3 and 4 (<see cref="SignInProvider.DeniedMeansDeprovision"/>) is a "no"; server errors, timeouts and a missing
/// answer are an outage; everything else means sign in again. Rigging has one role, so a lower role is no role.
/// </summary>
internal static class PromptNone
{
    /// <param name="error">The <c>error</c> the callback carried, if any.</param>
    /// <param name="noAnswer">The callback never came, or Rigging's own discovery or JWKS fetch failed before the redirect.</param>
    /// <param name="exchange">The token exchange for a code that came back, if any.</param>
    /// <param name="hintSubject">The <c>sub</c> of the hint, which a new token must repeat.</param>
    /// <param name="linkGrant">How the admin's link was made; without a mapping only a <c>cli</c> link grants Admin.</param>
    public static RenewalAnswer Map(
        string? error, bool noAnswer, TokenExchange? exchange, string hintSubject, SignInProvider provider, string linkGrant)
    {
        ArgumentNullException.ThrowIfNull(provider);
        if (noAnswer)
        {
            return new(RenewalResult.Outage, "no answer from the provider");
        }

        if (error is not null)
        {
            return error switch
            {
                "access_denied" when provider.DeniedMeansDeprovision => new(RenewalResult.EndAccess, "the provider refused the account"),
                "server_error" or "temporarily_unavailable" => new(RenewalResult.Outage, $"the provider answered {error}"),
                _ => new(RenewalResult.SignInAgain, $"the provider answered {Short(error)}"),
            };
        }

        if (exchange is null)
        {
            return new(RenewalResult.SignInAgain, "no code and no error");
        }

        // The outage answers win over every other reading of a token-endpoint answer, whatever its body says.
        if (exchange.Status is null or 408 or 429 or >= 500 ||
            exchange.OAuthError is "server_error" or "temporarily_unavailable" ||
            (exchange.Status is >= 400 and < 500 && exchange.OAuthError is null))
        {
            return new(RenewalResult.Outage, $"token endpoint {(exchange.Status?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "unreachable")}");
        }

        if (exchange.OAuthError is not null)
        {
            return new(RenewalResult.SignInAgain, $"token endpoint answered {Short(exchange.OAuthError)}");
        }

        if (!exchange.IdTokenValid)
        {
            return new(RenewalResult.SignInAgain, "the new ID token failed the checks");
        }

        // Checked first among the token's contents, so another person's token never ends this admin's access.
        if (!string.Equals(exchange.Subject, hintSubject, StringComparison.Ordinal))
        {
            return new(RenewalResult.SignInAgain, "subject-changed");
        }

        var granted = provider.HasMapping
            ? GroupMapping.Role(provider.GroupMappings, exchange.Groups ?? GroupList.Empty) is not null
            : linkGrant == Data.LinkGrants.Cli;
        if (!granted)
        {
            return new(RenewalResult.SignInAgain, exchange.Groups?.Incomplete == true ? "groups-unread" : "role-gone");
        }

        return exchange.SecondFactorProven || provider.TwoFactor == TwoFactorRule.TrustProvider
            ? new(RenewalResult.Renewed, "renewed", exchange.Issuer, exchange.ProviderSid, exchange.IdToken)
            : new(RenewalResult.SignInAgain, "no second-factor proof");
    }

    // An error code from the provider goes in the audit; anything odd is cut short.
    private static string Short(string value) => value.Length <= 40 && value.All(c => char.IsAsciiLetterOrDigit(c) || c == '_') ? value : "an unexpected error";
}
