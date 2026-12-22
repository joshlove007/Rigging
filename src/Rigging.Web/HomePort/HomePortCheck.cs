namespace Rigging.Web.HomePort;

/// <summary>
/// What Rigging tells people about its HomePort connection, on the Settings page's "Test connection" and the Apps
/// page. Only Rigging's own fixed sentences: the client's problem sentence plus, for a refused token, what to do
/// next (chosen by HomePort's stable problem code). Never the token or anything HomePort wrote.
/// </summary>
public static class HomePortCheck
{
    public static (bool Ok, string Sentence) Describe(HomePortSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (snapshot.GateApps is not { } gateApps)
        {
            return (false, Problem(snapshot) ?? "Rigging couldn't read HomePort's gate apps.");
        }

        // "Doesn't offer tabs yet" only when HomePort answered 404; tabs it offers but couldn't be read are a problem.
        var tabs = snapshot switch
        {
            { Tabs: { } list } => $" and {Count(list.Count, "tab")}.",
            { TabsNotOffered: true } => ". HomePort doesn't offer tabs yet, so the Tab column shows unknown.",
            _ => ", but not its tabs.",
        };
        var sentence = $"Connected: {Count(gateApps.Count, "gate app")}{tabs}";
        return Problem(snapshot) is { } problem ? (false, $"{sentence} {problem}") : (true, sentence);
    }

    /// <summary>The problem sentence with its next step, or null when there was no problem.</summary>
    public static string? Problem(HomePortSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return snapshot.Problem is not { } problem ? null
            : NextStep(snapshot.ProblemCode) is { } next ? $"{problem} {next}"
            : problem;
    }

    private static string? NextStep(string? code) => code switch
    {
        "auth.required" or "auth.token-refused" =>
            "Make a new service token for Rigging in HomePort (Admin > API tokens) and replace the HomePort service token in Rigging's Settings.",
        "auth.level" => "Make the token for a HomePort Admin who can still sign in.",
        _ => null,
    };

    private static string Count(int count, string noun) => count == 1 ? $"1 {noun}" : $"{count} {noun}s";
}
