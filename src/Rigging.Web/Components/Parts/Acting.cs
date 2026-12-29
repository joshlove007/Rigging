using Microsoft.AspNetCore.Components.Authorization;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;

namespace Rigging.Web.Components.Parts;

/// <summary>Who's doing a change from a live page, checked against the database first (<see cref="LiveSession"/>).</summary>
internal static class Acting
{
    public static async Task<Actor?> ActorAsync(
        IServiceScopeFactory scopes, Task<AuthenticationState> authentication, CircuitClient client, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        ArgumentNullException.ThrowIfNull(authentication);
        ArgumentNullException.ThrowIfNull(client);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        return await LiveSession.ActorAsync(db, (await authentication).User, ct) is { } name
            ? new Actor(name, client.Address)
            : null;
    }
}
