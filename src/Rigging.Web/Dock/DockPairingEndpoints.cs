using Microsoft.AspNetCore.Mvc;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Hosting;

namespace Rigging.Web.Dock;

/// <summary>
/// The answer to a Dock host's pairing request (protocol §10.3), posted from the approval page
/// (<see cref="Components.Pages.ConnectDock"/>) with anti-forgery protection, and the step that confirms it's the admin
/// before it. Ported from SHIP's <c>DockEndpoints.AnswerAsync</c> (SHIP 4b4dba06, src/Ship.Portal/Embedding/DockEndpoints.cs):
/// Rigging keeps pairings in its own settings (<see cref="HostingSettings.PairAsync"/>), where its admin authorization and
/// audit apply (§10.6).
/// </summary>
internal static partial class DockPairingEndpoints
{
    public static void MapDockPairing(this IEndpointRouteBuilder app)
    {
        app.MapPost(DockPairingNames.AnswerPath, AnswerAsync).ExcludeFromDescription();
        app.MapPost(DockPairingNames.ConfirmPath, ConfirmAsync).ExcludeFromDescription();
    }

    /// <summary>
    /// Whether Rigging may be paired with a host whose own gate serves it (§10.3, §13.7): its manifest allows it, and the
    /// host must be https and look like the same site as Rigging (the same name, or the same parent domain of two or more
    /// labels). Rigging can't tell by itself whether a host's gate serves it, so it relies on the host's <c>gated=1</c>.
    /// </summary>
    public static bool GatedAllowed(string hostOrigin, Uri rigging) =>
        Uri.TryCreate(hostOrigin, UriKind.Absolute, out var host) && host.Scheme == Uri.UriSchemeHttps && LooksSameSite(host, rigging);

    /// <summary>
    /// Whether a host and Rigging look like the same site: the same host name, or two DNS names sharing a parent domain of
    /// at least two labels (home.example.com and rigging.example.com). Without the Public Suffix List this is a guess,
    /// used to warn and to refuse gated pairing, never to allow framing.
    /// </summary>
    public static bool LooksSameSite(Uri host, Uri rigging)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(rigging);
        if (host.Scheme != rigging.Scheme)
        {
            return false;
        }

        var left = host.IdnHost.TrimEnd('.').ToLowerInvariant();
        var right = rigging.IdnHost.TrimEnd('.').ToLowerInvariant();
        if (left == right)
        {
            return true;
        }

        if (host.HostNameType != UriHostNameType.Dns || rigging.HostNameType != UriHostNameType.Dns)
        {
            return false;
        }

        static string? Parent(string name) => name.Split('.') is { Length: >= 2 } labels ? string.Join('.', labels[^2..]) : null;
        return Parent(left) is { } parent && parent == Parent(right) && left.Split('.').Length >= 3 | right.Split('.').Length >= 3;
    }

    /// <summary>Rigging's own address, for the same-site checks: the public one, else the one this request came to.</summary>
    public static Uri RiggingAddress(HostingSettings hosting, HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(hosting);
        ArgumentNullException.ThrowIfNull(request);
        return hosting.PublicAddress ?? new Uri($"{request.Scheme}://{request.Host}/");
    }

    private static async Task<IResult> AnswerAsync(
        [FromForm(Name = DockPairingNames.Marker)] string? marker,
        [FromForm(Name = DockPairingNames.HostOrigin)] string? origin,
        [FromForm(Name = DockPairingNames.HostName)] string? name,
        [FromForm(Name = DockPairingNames.ReturnUri)] string? returnUri,
        [FromForm(Name = DockPairingNames.State)] string? state,
        [FromForm(Name = DockPairingNames.Capabilities)] string? capabilities,
        [FromForm(Name = DockPairingNames.Gated)] string? gated,
        [FromForm(Name = DockPairingNames.DecisionField)] string? decision,
        [FromForm(Name = DockPairingNames.FullAppField)] string? fullAppField,
        HttpContext context,
        HostingSettings hosting,
        RiggingDb db,
        ILogger<HostingSettings> log)
    {
        // The page can't be framed; an answer posted from a frame is refused too.
        if (FramedSignIn.IsFramed(context.Request) ||
            DockPairingRequest.Read(marker, origin, name, returnUri, state, capabilities, gated, out _) is not { } request)
        {
            return Results.BadRequest();
        }

        if (await LiveSession.ActorAsync(db, context.User, CancellationToken.None) is not { } who)
        {
            return Results.LocalRedirect(SignInPaths.SignInFor(request.PagePath));
        }

        switch (decision)
        {
            case DockPairingNames.Deny:
                LogDeclined(log, who, request.Origin);
                return SeeOther(request.ReturnWith(DockPairingNames.Denied));
            case DockPairingNames.Allow:
                break;
            default:
                return Results.BadRequest();
        }

        if (request.Gated && !GatedAllowed(request.Origin, RiggingAddress(hosting, context.Request)))
        {
            LogDeclined(log, who, request.Origin);
            return SeeOther(request.ReturnWith(DockPairingNames.Denied));
        }

        // Only what was asked for and ticked; anything else in the form is ignored.
        var ticked = context.Request.Form[DockPairingNames.ApproveField].Select(value => value ?? string.Empty).ToHashSet(StringComparer.Ordinal);
        IReadOnlyList<string> approved = [.. request.Capabilities.Where(ticked.Contains)];
        var actor = new Actor(who, context.Connection.RemoteIpAddress?.ToString());
        var session = context.User.FindFirst(AdminClaims.SessionId)?.Value;
        var (result, fullApp) = await hosting.PairAsync(request.Origin, request.Name, approved, request.Gated, fullAppField == "on", actor, session, CancellationToken.None);
        switch (result.Outcome)
        {
            case HostingOutcome.NeedsStepUp:
                // The page asks for it, then the admin answers again.
                return Results.LocalRedirect(request.PagePath);
            case HostingOutcome.Refused:
                LogRefused(log, request.Origin, result.Message ?? "refused");
                return SeeOther(request.ReturnWith(DockPairingNames.Error));
            default:
                LogPaired(log, who, request.Origin, approved.Count == 0 ? "none" : string.Join(' ', approved), fullApp, request.Gated);
                return SeeOther(request.ReturnWith(DockPairingNames.Allowed, approved, fullApp));
        }
    }

    // A two-factor code for the pairing page, which is plain HTML (no live connection); back to the page either way.
    private static async Task<IResult> ConfirmAsync(
        [FromForm(Name = DockPairingNames.CodeField)] string? code,
        [FromForm(Name = "return")] string? back,
        HttpContext context,
        StepUp stepUp)
    {
        if (back is null || !back.StartsWith(DockPairingNames.PagePath + "?", StringComparison.Ordinal) || SignInPaths.LocalOrHome(back) != back)
        {
            return Results.BadRequest();
        }

        var session = context.User.FindFirst(AdminClaims.SessionId)?.Value;
        var confirmed = await stepUp.ConfirmCodeAsync(session, code, context.Connection.RemoteIpAddress?.ToString(), CancellationToken.None);
        return Results.LocalRedirect(confirmed ? back : back + "&" + ConnectDockWrongCode);
    }

    /// <summary>Added to the page's address after a code that didn't work, so it can say so.</summary>
    public const string ConnectDockWrongCode = "code=wrong";

    // §10.3: 303 to the validated return address.
    private static SeeOtherResult SeeOther(string location) => new(location);

    private sealed class SeeOtherResult(string location) : IResult
    {
        public Task ExecuteAsync(HttpContext httpContext)
        {
            httpContext.Response.StatusCode = StatusCodes.Status303SeeOther;
            httpContext.Response.Headers.Location = location;
            httpContext.Response.Headers.CacheControl = "no-store";
            return Task.CompletedTask;
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "{Admin} declined pairing with {Origin}.")]
    private static partial void LogDeclined(ILogger logger, string admin, string origin);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Pairing with {Origin} was refused: {Reason}")]
    private static partial void LogRefused(ILogger logger, string origin, string reason);

    [LoggerMessage(Level = LogLevel.Information, Message = "{Admin} paired {Origin}: capabilities {Capabilities}, everything works inside {FullApp}, gated {Gated}.")]
    private static partial void LogPaired(ILogger logger, string admin, string origin, string capabilities, bool fullApp, bool gated);
}
