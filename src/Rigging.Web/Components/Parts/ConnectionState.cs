using ConnectionInfo = Rigging.Web.Connections.ConnectionInfo;

namespace Rigging.Web.Components.Parts;

/// <summary>
/// What a connection's card says about it. Never surer than Rigging is: "Working" only after a try that worked,
/// "Saved, not checked" when it hasn't been tried since Rigging started, and a locked secret store before anything else.
/// </summary>
public static class ConnectionState
{
    /// <param name="checking">A try of it is running now.</param>
    public static (string Label, Tone Tone) Of(ConnectionInfo connection, bool checking)
    {
        ArgumentNullException.ThrowIfNull(connection);
        return connection switch
        {
            { Store: Rigging.Contracts.SecretStoreStates.Damaged } => ("Store damaged", Tone.Bad),
            { Locked: true } => ("Store locked", Tone.Bad),
            { Configured: false } => ("Needs setup", Tone.Warn),
            _ when checking => ("Checking…", Tone.Neutral),
            { Check: null } => ("Saved, not checked", Tone.Neutral),
            { Check.Ok: true } => ("Working", Tone.Good),
            _ => ("Not working", Tone.Bad),
        };
    }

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
