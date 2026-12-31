using System.Globalization;
using System.Net;
using Rigging.Contracts;
using Rigging.Contracts.Mail;

namespace Rigging.Agent.Alerts;

/// <summary>
/// Where the agent sends its own alerts: one ntfy topic, one Pushover user, or one mailbox through one mail server.
/// Kept whole, secrets included, as one entry in the agent's secret store.
/// </summary>
internal sealed record AlertTarget(
    string Channel,
    string Label,
    bool AllowLan = false,
    string? Server = null,
    string? Topic = null,
    string? Token = null,
    string? UserKey = null,
    string? AppToken = null,
    string? Host = null,
    int Port = 0,
    string? Security = null,
    string? Username = null,
    string? Password = null,
    string? From = null,
    string? To = null)
{
    public const string DefaultNtfyServer = "https://ntfy.sh";
    public const string PushoverUrl = "https://api.pushover.net/1/messages.json";
    private const int MaxLabel = 40;

    // A record would print the secrets; never let them reach a log line.
    public override string ToString() => $"AlertTarget {{ {Channel} }}";

    /// <summary>Where it goes, in words that hold no secret.</summary>
    public string Destination() => Channel switch
    {
        AgentAlertChannels.Ntfy => Uri.TryCreate(Server, UriKind.Absolute, out var server) ? $"ntfy on {server.Host}" : "ntfy",
        AgentAlertChannels.Pushover => "Pushover",
        _ => $"email through {Host} to {MailAddresses.Mask(To ?? "")}",
    };

    public AgentAlertTargetView View(DateTimeOffset? confirmedAt) => new(Channel, Destination(), Label, confirmedAt);

    /// <summary>A target from what an admin typed, or why it can't be one. Secrets are already opened.</summary>
    public static (AlertTarget? Target, string? Problem) Parse(
        string channel, IReadOnlyDictionary<string, string> values, IReadOnlyDictionary<string, string> secrets, string defaultLabel)
    {
        string? V(string key) => values.GetValueOrDefault(key)?.Trim() is { Length: > 0 } v ? v : null;
        string? S(string key) => secrets.GetValueOrDefault(key) is { Length: > 0 } v ? v : null;

        var label = V("label") ?? defaultLabel;
        if (label.Length > MaxLabel || label.Any(char.IsControl))
        {
            return (null, $"Give the host a name of at most {MaxLabel} characters for the alerts.");
        }

        var allowLan = string.Equals(V("allowLan"), "true", StringComparison.OrdinalIgnoreCase);
        switch (channel)
        {
            case AgentAlertChannels.Ntfy:
                var server = V("server") ?? DefaultNtfyServer;
                if (HttpsProblem(server, "ntfy server", allowLan) is { } bad)
                {
                    return (null, bad);
                }

                var topic = S("topic");
                if (topic is not { Length: >= 1 and <= 64 } || !topic.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
                {
                    return (null, "Choose an ntfy topic: 1 to 64 letters, digits, dashes or underscores. On ntfy.sh, a long random one, since anyone who knows it can read it.");
                }

                var token = S("token");
                if (token is { Length: > 200 } || (token?.Any(c => c is <= ' ' or >= (char)127) ?? false))
                {
                    return (null, "That ntfy access token doesn't look right.");
                }

                return (new(channel, label, allowLan, Server: server, Topic: topic, Token: token), null);

            case AgentAlertChannels.Pushover:
                var user = S("userKey");
                var app = S("appToken");
                if (!IsPushoverKey(user) || !IsPushoverKey(app))
                {
                    return (null, "Give the Pushover user key and the application's API token: 30 letters and digits each.");
                }

                return (new(channel, label, UserKey: user, AppToken: app), null);

            case AgentAlertChannels.Email:
                var host = V("host");
                if (host is not { Length: <= 253 } || Uri.CheckHostName(host) is UriHostNameType.Unknown or UriHostNameType.Basic
                    || HostProblem(host, "mail server", allowLan) is not null)
                {
                    return (null, HostProblem(host ?? "", "mail server", allowLan) ?? "Give the mail server's name or address.");
                }

                var security = V("security") ?? MailSettings.SecurityTls;
                if (security is not (MailSettings.SecurityTls or MailSettings.SecurityStartTls or MailSettings.SecurityNone))
                {
                    return (null, "Choose how the mail server is secured: tls, starttls or none.");
                }

                var port = V("port") is { } typed
                    ? int.TryParse(typed, NumberStyles.None, CultureInfo.InvariantCulture, out var p) ? p : -1
                    : security switch { MailSettings.SecurityTls => 465, MailSettings.SecurityStartTls => 587, _ => 25 };
                if (port is < 1 or > 65535)
                {
                    return (null, "Give the mail server's port, 1 to 65535.");
                }

                var (from, to) = (V("from"), V("to"));
                if (!MailAddresses.IsUsable(from) || !MailAddresses.IsUsable(to))
                {
                    return (null, "Give the address the alerts come from and the one they go to.");
                }

                var (username, password) = (V("username"), S("password"));
                if ((username is null) != (password is null))
                {
                    return (null, "Give both the mail server's user name and password, or neither.");
                }

                if (password is not null && security == MailSettings.SecurityNone)
                {
                    return (null, "The agent doesn't send a mail password without TLS. Choose tls or starttls.");
                }

                return (new(channel, label, allowLan, Host: host, Port: port, Security: security, Username: username,
                    Password: password, From: from, To: to), null);

            default:
                return (null, "Choose ntfy, Pushover or email.");
        }
    }

    private static bool IsPushoverKey(string? key) => key is { Length: 30 } && key.All(char.IsAsciiLetterOrDigit);

    /// <summary>What's wrong with an https address to send alerts to, or null (the control plane's rules, AlertNetwork).</summary>
    internal static string? HttpsProblem(string url, string what, bool allowLan)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            return $"The {what} must be an https:// address.";
        }

        if (uri.UserInfo.Length > 0 || uri.Fragment.Length > 0)
        {
            return $"The {what} can't hold a user name, password or #fragment.";
        }

        return HostProblem(uri.Host, what, allowLan);
    }

    private static string? HostProblem(string host, string what, bool allowLan)
    {
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return $"The agent doesn't send alerts to its own host ({what}).";
        }

        if (IPAddress.TryParse(host.Trim('[', ']'), out var literal) && !OutboundAddresses.IsAllowed(literal, allowLan))
        {
            return OutboundAddresses.IsAllowed(literal, allowPrivate: true)
                ? $"The {what} is on your local network: turn on \"Allow LAN addresses\" to send alerts there."
                : $"The agent doesn't send alerts to loopback, link-local, multicast or metadata addresses ({what}).";
        }

        return null;
    }
}
