using Rigging.Web.Status;

namespace Rigging.Web.Components.Parts;

/// <summary>
/// How many routes HomePort's gate has and how many lead to an app Rigging sees, said the same way everywhere. When
/// HomePort couldn't be read the count is unknown, never 0.
/// </summary>
public static class GateRouteText
{
    /// <summary>Where each route is followed to its end, so an unmatched one can be looked into.</summary>
    public const string RoutesPage = "/proxy";

    /// <summary>Routes that lead to an app on a paired host (each address and path once).</summary>
    public static int Matched(StatusReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        return report.Apps.SelectMany(a => a.Status.Route.Routes).Select(r => (r.Host, r.PathPrefix)).Distinct().Count();
    }

    /// <summary>Routes that lead nowhere Rigging can tell; null when the gate's routes aren't known.</summary>
    public static int? Unmatched(StatusReport report) =>
        report?.GateRoutes is { } total ? Math.Max(0, total - Matched(report)) : null;

    /// <summary>"5 routes, 2 matched to apps", "3 routes", or "routes unknown" when HomePort couldn't be read.</summary>
    public static string Summary(StatusReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (report.GateRoutes is not { } total)
        {
            return "routes unknown: HomePort can't be read";
        }

        var matched = Matched(report);
        return matched >= total ? Format.Count(total, "route") : $"{Format.Count(total, "route")}, {matched} matched to apps";
    }

    /// <summary>Why some routes don't match an app, for after <see cref="Summary"/>.</summary>
    public const string WhyUnmatched =
        "Rigging matches a route to an app by where it points: it needs each host's address, and HomePort's container when a route points at 127.0.0.1.";
}
