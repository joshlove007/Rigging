namespace Rigging.Web.HomePort;

/// <summary>The Settings page's "Test connection": one sentence about what was read, never the token.</summary>
public static class HomePortCheck
{
    public static (bool Ok, string Sentence) Describe(HomePortSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (snapshot.GateApps is not { } gateApps)
        {
            return (false, snapshot.Problem ?? "Rigging couldn't read HomePort's gate apps.");
        }

        var tabs = snapshot.Tabs is { } list ? Count(list.Count, "tab") : "tabs aren't available";
        var sentence = $"Connected: {Count(gateApps.Count, "gate app")} and {tabs}.";
        return snapshot.Problem is { } problem ? (false, $"{sentence} {problem}") : (true, sentence);
    }

    private static string Count(int count, string noun) => count == 1 ? $"1 {noun}" : $"{count} {noun}s";
}
