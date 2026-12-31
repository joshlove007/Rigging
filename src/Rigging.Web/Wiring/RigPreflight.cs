using Rigging.Web.Components.Parts;

namespace Rigging.Web.Wiring;

/// <summary>Where a person goes to clear what stops a rig.</summary>
internal sealed record RigFix(string Label, string Href);

/// <summary>
/// Why Rig can't work as the form stands. With <see cref="Major"/> it's something outside the form's own fields, so
/// the page says it at the top with the ways to fix it; otherwise it's said by the button.
/// </summary>
internal sealed record RigBlock(string Text, bool Major = false, params RigFix[] Fixes)
{
    /// <summary>It's about where the app listens, which its compose file settles.</summary>
    public bool AboutListening { get; init; }
}

/// <summary>The form as it stands, and what was found when it was opened.</summary>
/// <param name="Proxy">The chosen reverse proxy rule, with its typed destination; null for none.</param>
/// <param name="ProxyKnowsGate">Rigging can tell where that proxy would reach HomePort's gate.</param>
/// <param name="Upstream">What's in "Where the app listens".</param>
/// <param name="Suggested">What Rigging would use, or why it can't tell.</param>
/// <param name="Record">What an earlier rig of this app made.</param>
/// <param name="Taken">Names other apps are rigged at.</param>
/// <param name="ChooseFrom">The app's name, when several of its services could be opened and none is chosen.</param>
internal sealed record RigForm(
    string HostId, string? Host, string? TabName, string? Category, bool NewCategory,
    bool HomePort, string? HomePortProblem, bool Gate, bool Tab, bool Dns, IReadOnlyList<string> Zones,
    int Proxies, WireProxy? Proxy, bool ProxyKnowsGate, string? Upstream, UpstreamChoice Suggested, string? HealthPath,
    WiringRecord? Record, IReadOnlySet<string> Taken, string? ChooseFrom = null);

/// <summary>
/// What's already known to make a rig fail, or make nothing, before the button is pressed. It mirrors the checks in
/// <see cref="WirePipeline"/>, which stay: things can change between opening the page and pressing Rig.
/// </summary>
internal static class RigPreflight
{
    private static readonly RigFix Portals = new("Connect HomePort", "/settings/portals");

    /// <summary>The first thing that stops it, or null when Rig can be pressed.</summary>
    public static RigBlock? Check(RigForm form)
    {
        var gate = form.Gate && form.HomePort;
        var tab = form.Tab && form.HomePort;

        if (form.Record is null && !form.HomePort && form.Proxies == 0 && form.Zones.Count == 0)
        {
            return new("There's nothing for Rig to make yet. Connect HomePort for a sign-in gate and a tab, a DNS provider "
                + "for the name, or a Synology DSM for a reverse proxy rule.", true,
                Portals, new("Add a DNS provider", "/settings/dns"), new("Connect Synology DSM", "/settings/proxies"));
        }

        var hasHomePort = form.Record is { } made && !made.OwnerRef.StartsWith(WirePipeline.DnsOnlyRef, StringComparison.Ordinal);
        if (hasHomePort && form.Record!.Unwire is not null)
        {
            return new("Unrigging this app is waiting for approval in HomePort.", true);
        }

        if ((gate || tab) && form.HomePortProblem is { } problem)
        {
            return new($"HomePort can't be used right now. {problem}", true, new RigFix("Check the HomePort connection", "/settings/portals"));
        }

        if (WirePipeline.ProxyChangeRefused(form.Record, form.Proxy, gate))
        {
            return new("This app has a reverse proxy rule from before. Unrig it first to change that.", true);
        }

        if (Upstream(form, gate) is { } upstream)
        {
            return upstream;
        }

        var name = form.Host?.Trim().TrimEnd('.').ToLowerInvariant() ?? "";
        if (name.Length == 0)
        {
            return new("Type a web address first.");
        }

        if (!WirePipeline.IsHostName(name))
        {
            return new("Enter a full web address like app.example.com.");
        }

        if (form.Record is null && form.Taken.Contains(name))
        {
            return new($"Another app is rigged at {name}. Choose another name.");
        }

        // The pipeline asks for a tab name even without a tab: it names the rig.
        if (tab && string.IsNullOrWhiteSpace(form.TabName))
        {
            return new("Give the tab a name.");
        }

        if (tab && form.NewCategory && string.IsNullOrWhiteSpace(form.Category))
        {
            return new("Name the new category.");
        }

        if (form.Proxy?.Target is { } target && !WirePipeline.IsAddress(target.Trim()))
        {
            return new("\"DSM sends to\" must be an address like http://192.168.1.10:8080.");
        }

        if (!string.IsNullOrWhiteSpace(form.HealthPath) && !WirePipeline.IsHealthPath(form.HealthPath.Trim()))
        {
            return new("The page to check starts with / and has no spaces.");
        }

        var record = form.Dns && form.Zones.Any(z => name.EndsWith("." + z, StringComparison.Ordinal));
        if (form.Record is null && !gate && !tab && form.Proxy is null && !record)
        {
            return new("As it stands Rig would make nothing. Turn on the gate or the tab, choose a DSM rule, or use a name in "
                + "a zone Rigging can add it to.");
        }

        return null;
    }

    // Mirrors the pipeline's first step: whether it needs to know where the app listens, and whether it can.
    private static RigBlock? Upstream(RigForm form, bool gate)
    {
        var proxyNeedsIt = form.Proxy is { Target: null };
        if (!gate && !proxyNeedsIt)
        {
            return null;
        }

        var typed = form.Upstream?.Trim();
        if (string.IsNullOrEmpty(typed) && form.ChooseFrom is { } app)
        {
            return new($"Choose which part of {app} people should open.");
        }

        if (string.IsNullOrEmpty(typed))
        {
            // Cleared by hand: Rigging picks it again.
            typed = form.Suggested.Upstream;
        }
        else if (typed != form.Suggested.Upstream && !WirePipeline.IsUpstream(typed))
        {
            return new("\"Where the app listens\" must be an address like http://192.168.1.10:8080.");
        }

        if (typed is null)
        {
            var host = new RigFix(form.Suggested.Gap == UpstreamGap.NoLanAddress ? "Set this host's address" : "Check the host's network settings",
                $"{Links.Host(form.HostId)}#network");
            return new($"Rig can't reach this app yet. {form.Suggested.Note} You can also type where it listens under Advanced.", true, host)
            {
                AboutListening = true,
            };
        }

        // Only Rigging's own pick is held to this, as in the pipeline: a typed address is sent as it is, and
        // http://localhost:8080 is the usual rule on a DSM.
        if (proxyNeedsIt && !gate && typed == form.Suggested.Upstream && !WirePipeline.IsLanName(typed))
        {
            return new($"{typed} only works inside Docker, so the reverse proxy can't reach it. Publish a port, or type "
                + "\"DSM sends to\" under Advanced.", true);
        }

        return proxyNeedsIt && gate && !form.ProxyKnowsGate
            ? new("Rigging can't tell where HomePort's gate listens. Type \"DSM sends to\" under Advanced.", true)
            : null;
    }
}
