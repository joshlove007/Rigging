using ConnectionCheck = Rigging.Web.Connections.ConnectionCheck;
using ConnectionInfo = Rigging.Web.Connections.ConnectionInfo;

namespace Rigging.Web.Components.Parts;

/// <summary>
/// What a connection's card says about it. Never surer than Rigging is: "OK" only after a try that worked,
/// a dash ("not checked yet") when it hasn't been tried since Rigging started, and a locked secret store before anything else.
/// </summary>
public static class ConnectionState
{
    /// <param name="checking">A try of it is running now.</param>
    /// <summary>
    /// A connection in the suite's status words (OwnWaters docs/glossary.md, D4): OK, Needs setup, Problem, or a dash
    /// while it hasn't been tried. The detail says more after the dot ("Problem · store locked").
    /// </summary>
    public static (string Label, Tone Tone, string? Detail) Of(ConnectionInfo connection, bool checking)
    {
        ArgumentNullException.ThrowIfNull(connection);
        return connection switch
        {
            { Store: Rigging.Contracts.SecretStoreStates.Damaged } => ("Problem", Tone.Bad, "store damaged"),
            { Locked: true } => ("Problem", Tone.Bad, "store locked"),
            { Configured: false } => ("Needs setup", Tone.Warn, null),
            _ when checking => (AppFacts.Unknown, Tone.Neutral, "checking…"),
            { Check: null } => (AppFacts.Unknown, Tone.Neutral, "not checked yet"),
            { Check.Ok: true } => ("OK", Tone.Good, null),
            _ => ("Problem", Tone.Bad, null),
        };
    }

    /// <summary>
    /// Saved connections that count on the settings overview: set up, or kept behind a locked store (the agent reports
    /// those as not set up, which they aren't).
    /// </summary>
    public static bool Saved(ConnectionInfo connection) => connection is { Configured: true } or { Locked: true };

    /// <summary>
    /// What a settings tile says about a kind of connection: the worst of them first, and "OK" only when every
    /// one was tried and worked. Null when none is saved.
    /// </summary>
    /// <param name="working">The detail when all of them work, such as "Arcane on josh-pc".</param>
    /// <param name="checking">Keys of the connections being tried right now; "Checking" is said only for those.</param>
    public static (string State, Tone Tone, string Detail)? Tile(
        IReadOnlyList<ConnectionInfo> saved, string working, IReadOnlySet<string>? checking = null)
    {
        ArgumentNullException.ThrowIfNull(saved);
        if (saved.Count == 0)
        {
            return null;
        }

        if (saved.FirstOrDefault(c => c.Locked) is { } locked)
        {
            return ("Problem", Tone.Bad, locked.StoreProblem!);
        }

        if (saved.FirstOrDefault(c => c.Check is { Ok: false }) is { } failing)
        {
            return ("Problem", Tone.Bad, $"{Where(failing)}: {failing.Check!.Message}");
        }

        var untried = saved.Where(c => c.Check is null).ToList();
        return untried.Count == 0 ? ("OK", Tone.Good, working)
            : untried.All(c => checking?.Contains(c.Key) == true) ? (AppFacts.Unknown, Tone.Neutral, $"Checking… {working}")
            : (AppFacts.Unknown, Tone.Neutral, $"Not checked yet. {working}");
    }

    /// <summary>
    /// A setup step for a kind of connection: done only once one of them was tried and worked, with a hint that says
    /// why not otherwise. Null hint: the step's usual one.
    /// </summary>
    /// <param name="checking">Keys of the connections being tried right now; "checking" is said only for those.</param>
    public static (bool Done, string? Hint) Step(IReadOnlyList<ConnectionInfo> saved, IReadOnlySet<string>? checking = null)
    {
        ArgumentNullException.ThrowIfNull(saved);
        if (saved.Any(c => c is { Locked: false, Check.Ok: true }))
        {
            return (true, null);
        }

        return saved switch
        {
            [] => (false, null),
            _ when saved.FirstOrDefault(c => c.Locked) is { } locked => (false, locked.StoreProblem),
            _ when saved.FirstOrDefault(c => c.Check is { Ok: false }) is { } failing =>
                (false, $"Saved, but it doesn't work. {Where(failing)}: {failing.Check!.Message}"),
            _ when saved.Any(c => c.Check is null && checking?.Contains(c.Key) == true) => (false, "Saved. Rigging is checking that it works."),
            _ => (false, "Saved, not checked yet. Open it and press Test."),
        };
    }

    /// <summary>
    /// The key a try is kept under: a portal's gate (<c>cp/1/gate</c>) shares its portal's (<c>cp/1</c>) try.
    /// </summary>
    public static string CheckKey(string key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return key.StartsWith("cp/", StringComparison.Ordinal) && key.EndsWith("/gate", StringComparison.Ordinal) ? key[..^"/gate".Length] : key;
    }

    /// <summary>
    /// A list read again, with the tries this page made itself put back where the list has an older one or none. A
    /// list read while a try was still running doesn't have its result yet, and would otherwise undo it.
    /// </summary>
    /// <param name="tried">This page's tries, by <see cref="CheckKey"/>.</param>
    public static IReadOnlyList<ConnectionInfo> KeepNewer(IReadOnlyList<ConnectionInfo> fresh, IReadOnlyDictionary<string, ConnectionCheck> tried)
    {
        ArgumentNullException.ThrowIfNull(fresh);
        ArgumentNullException.ThrowIfNull(tried);
        return
        [
            .. fresh.Select(c => tried.TryGetValue(CheckKey(c.Key), out var mine) && (c.Check is null || c.Check.At < mine.At)
                ? c with { Check = mine }
                : c),
        ];
    }

    private static string Where(ConnectionInfo connection) =>
        connection.HostName is { } host ? $"{connection.Name} on {host}" : connection.Name;

    /// <summary>The address fields of a connection form: they must be web addresses.</summary>
    public static bool IsAddressField(string key) => key is "url" or "webUrl";

    /// <summary>An http or https address with a host, as the agents and HomePort's client need.</summary>
    public static bool IsWebAddress(string? text) =>
        Uri.TryCreate(text?.Trim(), UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps) && uri.Host.Length > 0;

    /// <summary>
    /// What's wrong with a form before it's saved or tried, or null: an address that isn't a web address, or (for a new
    /// connection) a required field left empty.
    /// </summary>
    /// <param name="values">What was typed, by field; secrets included, only to see whether they're empty.</param>
    /// <param name="isNew">Adding one: nothing is saved yet to fall back on.</param>
    public static string? Problem(Rigging.Contracts.ProviderType type, IReadOnlyDictionary<string, string?> values, bool isNew)
    {
        ArgumentNullException.ThrowIfNull(type);
        ArgumentNullException.ThrowIfNull(values);
        foreach (var field in type.Fields)
        {
            var value = values.GetValueOrDefault(field.Key);
            if (!field.Secret && IsAddressField(field.Key) && !string.IsNullOrWhiteSpace(value) && !IsWebAddress(value))
            {
                return $"{field.Label}: that isn't a web address. Start with http:// or https://";
            }
        }

        if (isNew)
        {
            var missing = type.Fields
                .Where(f => f.Required && f.Default is null
                    && (f.Password ? string.IsNullOrEmpty(values.GetValueOrDefault(f.Key)) : string.IsNullOrWhiteSpace(values.GetValueOrDefault(f.Key))))
                .Select(f => f.Label)
                .ToList();
            if (missing.Count > 0)
            {
                return $"Fill in {(missing.Count == 1 ? missing[0] : $"{string.Join(", ", missing[..^1])} and {missing[^1]}")}.";
            }
        }

        return null;
    }
}
