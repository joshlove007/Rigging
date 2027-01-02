using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Rigging.Web.Auth;

/// <summary>The groups of sensitive changes; each has its own choice (OwnWaters docs/suite/confirm-its-you.md).</summary>
public enum ConfirmGroup
{
    Recovery,
    HostControl,
    Adopt,
    Installs,
    HostAlerts,
    Address,
    DynamicDns,
}

/// <summary>What a group asks. Ordered from weakest to strongest.</summary>
public enum ConfirmChoice
{
    DontAsk,
    Follow,
    EveryTime,
}

/// <summary>A group's key in the saved setting, and the words the settings page shows.</summary>
public sealed record ConfirmGroupInfo(ConfirmGroup Group, string Key, string Label, string Covers);

/// <summary>
/// "Confirm it's you before sensitive changes": on every <see cref="Hours"/> hours or off, and each group's own choice.
/// Unsaved, or saved as something unreadable, is <see cref="Default"/>. Who may frame Rigging isn't a group: it always
/// asks (<see cref="ConfirmScope.ForFraming"/>).
/// </summary>
public sealed class ConfirmPolicy : IEquatable<ConfirmPolicy>
{
    public const int DefaultHours = 8;
    public const int MinHours = 1;
    public const int MaxHours = 24;

    public static readonly IReadOnlyList<ConfirmGroupInfo> Groups =
    [
        new(ConfirmGroup.Recovery, "recovery", "Recovery", "Show, replace and use a host's recovery key, and download the disaster recovery export."),
        new(ConfirmGroup.HostControl, "host-control", "Host control", "Let Rigging change more on a host, and remove an app."),
        new(ConfirmGroup.Adopt, "adopt", "Adopt all", "Adopt every app on a host at once."),
        new(ConfirmGroup.Installs, "installs", "Sensitive installs", "Install a tunnel or remote-access app (a way in from the internet) or SHIP Directory, and set up Rigging's Caddy."),
        new(ConfirmGroup.HostAlerts, "host-alerts", "Host alerts", "Change or remove where a host's own alerts go."),
        new(ConfirmGroup.Address, "address", "Address and proxy settings", "Rigging's public and agent addresses, trusted proxies, taking away what a framing site may do, and sending events to HomePort."),
        new(ConfirmGroup.DynamicDns, "dynamic-dns", "Dynamic DNS", "Keep another DNS record on your public address."),
    ];

    public static readonly ConfirmPolicy Default = new(true, DefaultHours);

    private readonly ConfirmChoice[] _choices;

    public ConfirmPolicy(bool on, int hours)
        : this(on, hours, Enumerable.Repeat(ConfirmChoice.Follow, Groups.Count).ToArray())
    {
    }

    private ConfirmPolicy(bool on, int hours, ConfirmChoice[] choices)
    {
        On = on;
        Hours = Math.Clamp(hours, MinHours, MaxHours);
        _choices = choices;
    }

    public bool On { get; }

    public int Hours { get; }

    public static ConfirmGroupInfo Info(ConfirmGroup group) => Groups.Single(g => g.Group == group);

    public ConfirmChoice ChoiceFor(ConfirmGroup group) => _choices[(int)group];

    public ConfirmPolicy With(ConfirmGroup group, ConfirmChoice choice)
    {
        var choices = (ConfirmChoice[])_choices.Clone();
        choices[(int)group] = choice;
        return new(On, Hours, choices);
    }

    public ConfirmPolicy WithSetting(bool on, int hours) => new(on, hours, _choices);

    /// <summary>Whether <paramref name="next"/> asks less than this in any way: the setting, or any group.</summary>
    public bool IsWeakenedBy(ConfirmPolicy next) => Weakenings(next).Any();

    /// <summary>
    /// What <paramref name="next"/> asks less of: each setting under its fixed name, with the words for before and after
    /// (docs/design-events.md §4, <c>io.logbook.security.weakened.v1</c>).
    /// </summary>
    public IEnumerable<(string Setting, string Before, string After)> Weakenings(ConfirmPolicy next)
    {
        ArgumentNullException.ThrowIfNull(next);
        // A longer time between asks is weaker too, though it's "on" before and after.
        if (On && (!next.On || next.Hours > Hours))
        {
            yield return ("confirm-its-you", "on", next.On ? "on" : "off");
        }

        foreach (var group in Groups.Where(g => next.ChoiceFor(g.Group) < ChoiceFor(g.Group)))
        {
            yield return ($"confirm-{group.Key}", Word(ChoiceFor(group.Group)), Word(next.ChoiceFor(group.Group)));
        }

        static string Word(ConfirmChoice choice) => choice switch
        {
            ConfirmChoice.EveryTime => "every-time",
            ConfirmChoice.DontAsk => "dont-ask",
            _ => "follow-setting",
        };
    }

    /// <summary>The stronger of two, for the setting and for each group: what a restore keeps.</summary>
    public static ConfirmPolicy Stronger(ConfirmPolicy a, ConfirmPolicy b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);
        var on = a.On || b.On;
        var hours = a.On && b.On ? Math.Min(a.Hours, b.Hours) : a.On ? a.Hours : b.Hours;
        return new(on, hours, Groups.Select(g => (ConfirmChoice)Math.Max((int)a.ChoiceFor(g.Group), (int)b.ChoiceFor(g.Group))).ToArray());
    }

    public static string Words(ConfirmChoice choice) => choice switch
    {
        ConfirmChoice.EveryTime => "Every time",
        ConfirmChoice.DontAsk => "Don't ask",
        _ => "Follow the setting",
    };

    /// <summary>In words, for the audit log.</summary>
    public string Describe()
    {
        var setting = On ? string.Create(CultureInfo.InvariantCulture, $"on, every {Hours} hour{(Hours == 1 ? "" : "s")}") : "off";
        var own = Groups.Where(g => ChoiceFor(g.Group) != ConfirmChoice.Follow)
            .Select(g => $"{g.Label}: {Words(ChoiceFor(g.Group)).ToLowerInvariant()}").ToList();
        return own.Count == 0 ? setting : $"{setting} ({string.Join(", ", own)})";
    }

    public string Serialize()
    {
        var groups = new JsonObject();
        foreach (var group in Groups.Where(g => ChoiceFor(g.Group) != ConfirmChoice.Follow))
        {
            groups[group.Key] = ChoiceFor(group.Group) == ConfirmChoice.EveryTime ? "every" : "never";
        }

        return new JsonObject { ["on"] = On, ["hours"] = Hours, ["groups"] = groups }.ToJsonString();
    }

    /// <summary>What <see cref="Serialize"/> wrote; null when there's nothing readable.</summary>
    public static ConfirmPolicy? TryParse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > 4096)
        {
            return null;
        }

        try
        {
            if (JsonNode.Parse(text) is not JsonObject json || json["on"] is not JsonValue on || json["hours"] is not JsonValue hours)
            {
                return null;
            }

            var policy = new ConfirmPolicy(on.GetValue<bool>(), hours.GetValue<int>());
            if (json["groups"] is JsonObject groups)
            {
                foreach (var group in Groups)
                {
                    var choice = groups[group.Key]?.GetValue<string>();
                    policy = choice switch
                    {
                        "every" => policy.With(group.Group, ConfirmChoice.EveryTime),
                        "never" => policy.With(group.Group, ConfirmChoice.DontAsk),
                        _ => policy,
                    };
                }
            }

            return policy;
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException or ArgumentException)
        {
            return null;
        }
    }

    public static ConfirmPolicy Parse(string? text) => TryParse(text) ?? Default;

    public bool Equals(ConfirmPolicy? other) => other is not null && On == other.On && Hours == other.Hours && _choices.SequenceEqual(other._choices);

    public override bool Equals(object? obj) => Equals(obj as ConfirmPolicy);

    public override int GetHashCode() => Serialize().GetHashCode(StringComparison.Ordinal);

    public override string ToString() => Describe();
}
