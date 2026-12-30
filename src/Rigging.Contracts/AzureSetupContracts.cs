namespace Rigging.Contracts;

/// <summary><c>azure.signin</c>: starts signing in to Azure with a device code.</summary>
/// <param name="Tenant">A tenant id or domain; null for the account's own.</param>
/// <param name="ClientId">The public client to sign in with; null for the agent's default.</param>
public sealed record AzureSignInArgs(string? Tenant = null, string? ClientId = null);

/// <summary>Where to type which code, or <see cref="Problem"/>.</summary>
public sealed record AzureSignIn(
    string? SessionId, string? UserCode, string? VerificationUrl, DateTimeOffset ExpiresAt, int IntervalSeconds,
    string? Problem = null);

/// <summary><c>azure.status</c> and <c>azure.cancel</c>.</summary>
public sealed record AzureSessionArgs(string SessionId);

public static class AzureSignInStates
{
    public const string Pending = "pending";
    public const string SignedIn = "signed-in";
    public const string Failed = "failed";
}

public sealed record AzureZone(string SubscriptionId, string SubscriptionName, string ResourceGroup, string Zone)
{
    /// <summary>The zone as <see cref="AzureCreateArgs.Zones"/> and a connection's <c>zones</c> field write it.</summary>
    public string Line => $"{SubscriptionId}/{ResourceGroup}/{Zone}";
}

public sealed record AzureSignInStatus(string State, string? Message, IReadOnlyList<AzureZone> Zones);

/// <summary>
/// <c>azure.create</c>: makes an app registration with a secret, gives it DNS Zone Contributor on exactly these zones and
/// saves it as an Azure DNS connection on the agent.
/// </summary>
/// <param name="Zones"><see cref="AzureZone.Line"/> of each chosen zone.</param>
/// <param name="ConnectionId">An existing Azure DNS connection to replace; null adds one.</param>
public sealed record AzureCreateArgs(
    string SessionId, string Name, IReadOnlyList<string> Zones, string? ConnectionId = null, int? Ttl = null);
