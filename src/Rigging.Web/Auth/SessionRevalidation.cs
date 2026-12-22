using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>
/// A live page (Blazor circuit) keeps the sign-in it started with, so it rechecks the session every minute: once it's
/// revoked, expired or its admin disabled, the page goes back to the sign-in page. An open page alone doesn't
/// keep the session alive; only requests from the browser slide the idle timeout.
/// </summary>
internal sealed class SessionRevalidation(ILoggerFactory loggerFactory, IServiceScopeFactory scopes)
    : RevalidatingServerAuthenticationStateProvider(loggerFactory)
{
    protected override TimeSpan RevalidationInterval => TimeSpan.FromMinutes(1);

    protected override async Task<bool> ValidateAuthenticationStateAsync(AuthenticationState authenticationState, CancellationToken cancellationToken)
    {
        if (authenticationState.User.FindFirst(AdminClaims.SessionId)?.Value is not { } sessionId)
        {
            return false;
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        return await AdminSessions.ValidateAsync(db, sessionId, slide: false, cancellationToken) is not null;
    }
}
