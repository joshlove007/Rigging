using Rigging.Web.Hosting;

namespace Rigging.Web.Dock;

/// <summary>The Dock pairing parameters (protocol §10) and the approval page's own fields.</summary>
internal static class DockPairingNames
{
    public const string PagePath = "/connect/dock";
    public const string AnswerPath = PagePath + "/answer";
    public const string ConfirmPath = PagePath + "/confirm";

    public const string Marker = "dock";
    public const string MarkerValue = "1";
    public const string HostOrigin = "host_origin";
    public const string HostName = "host_name";
    public const string ReturnUri = "return_uri";
    public const string State = "state";
    public const string Capabilities = "capabilities";
    public const string Permissions = "permissions";
    public const string Gated = "gated";
    public const string FullApp = "fullApp";
    public const string Result = "result";
    public const string Allowed = "allowed";
    public const string Denied = "denied";
    public const string Error = "error";

    // The approval form's own fields.
    public const string DecisionField = "decision";
    public const string ApproveField = "approve";
    public const string FullAppField = "full_app";
    public const string CodeField = "code";
    public const string Allow = "allow";
    public const string Deny = "deny";

    public const int MaxNameLength = 40;
}

/// <summary>
/// A Dock host asking to be paired (§10): its origin and name, where to send the browser back, its state value and the
/// capabilities it asks for. Everything is checked before an admin sees it, and again when they answer. Ported from SHIP's
/// <c>DockPairingRequest</c> (SHIP 4b4dba06, src/Ship.Portal/Embedding/DockPairingRequest.cs); Rigging offers no
/// surfaces, and checks the origin as its own frame ancestors are checked (<see cref="HostingSettings.CheckFrameAncestor"/>).
/// </summary>
/// <param name="Origin">The host's origin as Rigging stores and compares frame ancestors.</param>
/// <param name="Name">Plain text, trimmed, at most 40 characters; empty when none was given.</param>
/// <param name="Return">The return address: on exactly <paramref name="Origin"/>, no user info, query or fragment.</param>
/// <param name="State">Echoed back unchanged.</param>
/// <param name="Capabilities">The capabilities asked for that Rigging offers, in Rigging's order (unknown ones are ignored).</param>
/// <param name="Gated">The host's own gate serves Rigging (§13.7, <c>gated=1</c>).</param>
internal sealed record DockPairingRequest(string Origin, string Name, Uri Return, string State, IReadOnlyList<string> Capabilities, bool Gated)
{
    public const int MaxReturnLength = 2048;
    public const int MaxStateLength = 512;
    public const int MaxCapabilitiesLength = 512;
    public const int MaxPermissionsLength = 512;
    public const int MaxPermissions = 16;

    /// <summary>
    /// The browser features the host says it will let Rigging's frame use (its iframe <c>allow</c>), from the optional
    /// <c>permissions</c> parameter (§10): shown to the admin, never sent back.
    /// </summary>
    public IReadOnlyList<string> Permissions { get; init; } = [];

    /// <summary>The tokens of a <c>permissions</c> parameter: lowercase letters, digits and hyphens, at most 64 each.</summary>
    public static IReadOnlyList<string> ReadPermissions(string? permissions) =>
        permissions is null || permissions.Length > MaxPermissionsLength
            ? []
            : [.. permissions.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Where(token => token.Length <= 64 && token[0] is >= 'a' and <= 'z' && token.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-'))
                .Distinct(StringComparer.Ordinal)
                .Take(MaxPermissions)];

    /// <summary>The request, or null with what's wrong in <paramref name="problem"/>.</summary>
    public static DockPairingRequest? Read(
        string? marker, string? origin, string? name, string? returnUri, string? state, string? capabilities, string? gated, out string? problem)
    {
        problem = null;
        if (marker != DockPairingNames.MarkerValue)
        {
            problem = "It isn't a Dock pairing request.";
            return null;
        }

        if (origin is null || origin.Length > 300 || HostingSettings.CheckFrameAncestor(origin, out var canonical) is not null)
        {
            problem = "The portal's address isn't one Rigging can be shown in. It must be https (http only on this computer), with nothing after the host name.";
            return null;
        }

        var label = Clean(name);
        if (label is null)
        {
            problem = $"The portal's name must be plain text, at most {DockPairingNames.MaxNameLength} characters.";
            return null;
        }

        // Same origin as the host; no user info, query or fragment; https unless the host itself is on http.
        if (returnUri is null || returnUri.Length > MaxReturnLength || returnUri.IndexOfAny(['?', '#']) >= 0 ||
            !Uri.TryCreate(returnUri, UriKind.Absolute, out var back) || back.UserInfo.Length > 0 ||
            back.Scheme is not ("https" or "http") || OriginOf(back) != canonical)
        {
            problem = "The address to go back to isn't on the portal's own address, or it has a query or fragment.";
            return null;
        }

        if (state is not { Length: > 0 and <= MaxStateLength } || state.Any(c => c is < '!' or > '~'))
        {
            problem = "The request is missing its state value, or it isn't plain text.";
            return null;
        }

        if (capabilities is { Length: > MaxCapabilitiesLength })
        {
            problem = "The request asks for too much.";
            return null;
        }

        var asked = (capabilities ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return new DockPairingRequest(canonical, label, back, state, [.. DockScript.Capabilities.Where(asked.Contains)], gated == "1");
    }

    /// <summary>The canonical origin of an absolute http(s) address, as frame ancestors are stored.</summary>
    public static string OriginOf(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        var host = uri.HostNameType == UriHostNameType.IPv6 ? uri.Host : uri.IdnHost;
        return $"{uri.Scheme}://{host.ToLowerInvariant()}{(uri.IsDefaultPort ? string.Empty : $":{uri.Port}")}";
    }

    /// <summary>
    /// The return address with the state and the result, and on an allowed answer the approved capabilities, whether
    /// everything works inside (Dock 1.3, <c>fullApp</c>) and <c>gated=1</c> for a gated pairing.
    /// </summary>
    public string ReturnWith(string result, IReadOnlyList<string>? approved = null, bool fullApp = false) =>
        $"{Return.AbsoluteUri}?{DockPairingNames.State}={Uri.EscapeDataString(State)}&{DockPairingNames.Result}={result}" +
        (approved is null ? string.Empty : $"&{DockPairingNames.Capabilities}={Uri.EscapeDataString(string.Join(' ', approved))}") +
        (approved is null || !Gated ? string.Empty : $"&{DockPairingNames.Gated}=1") +
        (approved is null ? string.Empty : $"&{DockPairingNames.FullApp}={(fullApp ? '1' : '0')}");

    /// <summary>The approval page's own address for this request (after confirming it's you, Rigging comes back to it).</summary>
    public string PagePath =>
        $"{DockPairingNames.PagePath}?{DockPairingNames.Marker}={DockPairingNames.MarkerValue}" +
        $"&{DockPairingNames.HostOrigin}={Uri.EscapeDataString(Origin)}" +
        (Name.Length > 0 ? $"&{DockPairingNames.HostName}={Uri.EscapeDataString(Name)}" : string.Empty) +
        $"&{DockPairingNames.ReturnUri}={Uri.EscapeDataString(Return.AbsoluteUri)}&{DockPairingNames.State}={Uri.EscapeDataString(State)}" +
        $"&{DockPairingNames.Capabilities}={Uri.EscapeDataString(string.Join(' ', Capabilities))}" +
        (Gated ? $"&{DockPairingNames.Gated}=1" : string.Empty) +
        (Permissions.Count > 0 ? $"&{DockPairingNames.Permissions}={Uri.EscapeDataString(string.Join(' ', Permissions))}" : string.Empty);

    /// <summary>The name to show: the one given, else the host name.</summary>
    public string DisplayName => Name.Length > 0 ? Name : new Uri(Origin).Host;

    public override string ToString() => $"{nameof(DockPairingRequest)} {{ Origin = {Origin} }}";

    /// <summary>
    /// Text as §6 asks: tab, LF and CR become a space; other controls, bidi overrides and zero-width characters are removed
    /// (before whitespace is mapped, since .NET counts VT, FF and NEL as whitespace); whitespace collapsed; null when too long.
    /// </summary>
    internal static string? Clean(string? text)
    {
        var kept = new string([.. (text ?? string.Empty).Where(c => !IsHidden(c)).Select(c => char.IsWhiteSpace(c) ? ' ' : c)]);
        var collapsed = string.Join(' ', kept.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return collapsed.Length <= DockPairingNames.MaxNameLength ? collapsed : null;
    }

    private static bool IsHidden(char c) =>
        (char.IsControl(c) && c is not ('\t' or '\n' or '\r')) ||
        c is >= '\u202A' and <= '\u202E' or >= '\u2066' and <= '\u2069' or >= '\u200B' and <= '\u200F' or '\uFEFF';
}
