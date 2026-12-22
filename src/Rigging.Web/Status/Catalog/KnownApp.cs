using System.Text.Json.Serialization;

namespace Rigging.Web.Status.Catalog;

/// <summary>An entry of the built-in app index: how to recognise an app by its image and what Rigging knows about it.</summary>
/// <param name="Images">Repository names without tag; with a registry they match that registry only.</param>
/// <param name="Icon">
/// Slug in homarr-labs/dashboard-icons, loaded at run time: <c>name</c> for its SVG, <c>name.png</c> when only a PNG
/// exists, empty when it has no icon there.
/// </param>
/// <param name="Suggest">First label of a suggested address, such as <c>photos</c>. Only ever a suggestion.</param>
/// <param name="HttpPort">The container port its web UI usually listens on, when that's well known.</param>
public sealed record KnownApp(
    string Id,
    string Name,
    string Category,
    IReadOnlyList<string> Images,
    string Icon,
    string Suggest,
    SignInSupport SignIn,
    string? OidcNotes = null,
    int? HttpPort = null);

/// <summary>How an app can sign people in, as far as the index knows. Says nothing about what's configured.</summary>
public enum SignInSupport
{
    Unknown,

    /// <summary>Can sign people in with an OpenID Connect provider.</summary>
    Oidc,

    /// <summary>Has no useful sign-in of its own and relies on the gate in front of it.</summary>
    [JsonStringEnumMemberName("gate-only")]
    GateOnly,

    /// <summary>Has its own accounts and no OIDC.</summary>
    Own,
}
