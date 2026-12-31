using System.Net;
using System.Net.Sockets;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Settings;

namespace Rigging.Web.Hosting;

/// <summary>One frame ancestor or trusted proxy, and whether it comes from the server's settings (Compose).</summary>
public sealed record HostingEntry(string Value, bool FromCompose);

/// <summary>What a change on Settings › Address and framing did.</summary>
public enum HostingOutcome
{
    Saved,

    /// <summary>Nothing to change: the value was already there, or already gone.</summary>
    Unchanged,

    /// <summary>The change widens who Rigging trusts, and the session hasn't confirmed it's the admin just now.</summary>
    NeedsStepUp,

    /// <summary>The value isn't allowed; the message says why.</summary>
    Refused,
}

public sealed record HostingResult(HostingOutcome Outcome, string? Message = null)
{
    public bool Ok => Outcome is HostingOutcome.Saved or HostingOutcome.Unchanged;
}

/// <summary>
/// Rigging's public address, the sites that may frame it (frame ancestors) and the reverse proxies it believes
/// (trusted proxies), changed on Settings › Address and framing. The server's settings (Compose) stay the floor: their
/// frame ancestors and proxies always apply and can't be removed here, and their public address applies until one is
/// saved here (clearing it falls back). Every change is audited, applies on the next request with no restart, and one
/// that widens trust (a site or proxy added, the address changed) needs the session to have just confirmed it's the
/// admin (<see cref="StepUp"/>) and raises a security alert. Values are stored the way the CSP, dock.js and the wiring
/// compare them (<see cref="SecurityHeaders.NormalizeOrigin"/>), so the three always agree.
/// </summary>
public sealed partial class HostingSettings : IDisposable
{
    internal const string FrameAncestorsKey = "hosting.frame-ancestors";
    internal const string TrustedProxiesKey = "hosting.trusted-proxies";
    internal const string PublicUrlKey = "hosting.public-url";
    internal const string PreviousPublicUrlKey = "hosting.public-url.previous";

    /// <summary>Frame ancestors and trusted proxies saved here, each; Compose's don't count.</summary>
    public const int MaxEntries = 20;

    /// <summary>The widest trusted proxy range: a wider one lets nearly anyone claim any client address.</summary>
    public const int MinIPv4Prefix = 8;

    public const int MinIPv6Prefix = 32;

    /// <summary>
    /// Wider than this, a range must lie in private, unique-local or loopback space: anyone in a public range could
    /// claim to be on the local network, and so use the local account.
    /// </summary>
    public const int PublicIPv4Prefix = 24;

    public const int PublicIPv6Prefix = 64;

    private readonly IServiceScopeFactory _scopes;
    private readonly IConfiguration _config;
    private readonly PublicUrl _publicUrl;
    private readonly StepUp _stepUp;
    private readonly ISecurityAlerts _alerts;
    private readonly SignInSettings _signIn;
    private readonly ILogger<HostingSettings> _log;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly IReadOnlyList<string> _composeAncestors;
    private readonly IReadOnlyList<IPNetwork> _composeProxies;
    private volatile State _state;

    internal HostingSettings(
        IServiceScopeFactory scopes, IConfiguration config, PublicUrl publicUrl, StepUp stepUp, ISecurityAlerts alerts,
        SignInSettings signIn, ILogger<HostingSettings> log)
    {
        _scopes = scopes;
        _config = config;
        _publicUrl = publicUrl;
        _stepUp = stepUp;
        _alerts = alerts;
        _signIn = signIn;
        _log = log;
        var ancestors = SecurityHeaders.FrameAncestors(config);
        _composeAncestors = ancestors == "'none'" ? [] : ancestors.Split(' ');
        _composeProxies = TrustedProxies.Networks(config);
        _state = Build([], [], null);
    }

    private sealed record State(
        IReadOnlyList<HostingEntry> Ancestors, string AncestorsCsp, IReadOnlyList<HostingEntry> Proxies,
        IReadOnlyList<IPNetwork> ProxyNetworks, Uri? Previous);

    /// <summary>The frame ancestors in effect as a CSP source list, <c>'none'</c> when there are none.</summary>
    public string FrameAncestors => _state.AncestorsCsp;

    /// <summary>The frame ancestors in effect, Compose's first.</summary>
    public IReadOnlyList<HostingEntry> FrameAncestorEntries => _state.Ancestors;

    /// <summary>The trusted proxies in effect, Compose's first.</summary>
    public IReadOnlyList<HostingEntry> TrustedProxyEntries => _state.Proxies;

    /// <summary>The trusted proxies in effect, as networks for <see cref="TrustedProxies.Resolve"/>.</summary>
    public IReadOnlyList<IPNetwork> Proxies => _state.ProxyNetworks;

    /// <summary>The public address in effect; null when neither Compose nor Rigging has one.</summary>
    public Uri? PublicAddress => _publicUrl.Base;

    /// <summary>The public address in the server's settings, used while none is saved here.</summary>
    public Uri? ComposePublicAddress => _publicUrl.Compose;

    /// <summary>Whether the public address in effect was saved here rather than coming from Compose.</summary>
    public bool PublicAddressSaved => _publicUrl.Saved is not null;

    /// <summary>The address in effect before the last change of it, for a one-click undo; null when there wasn't one.</summary>
    public Uri? PreviousPublicAddress => _state.Previous;

    /// <summary>Reads what's saved (needs the database migrated). Called at startup and after every change.</summary>
    public async Task LoadAsync(CancellationToken ct)
    {
        await using var scope = _scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var rows = await db.Settings.AsNoTracking()
            .Where(s => s.Key == FrameAncestorsKey || s.Key == TrustedProxiesKey || s.Key == PublicUrlKey || s.Key == PreviousPublicUrlKey)
            .ToDictionaryAsync(s => s.Key, s => s.Value, ct);

        var ancestors = new List<string>();
        foreach (var value in Split(rows.GetValueOrDefault(FrameAncestorsKey)))
        {
            if (CheckFrameAncestor(value, out var origin) is null)
            {
                ancestors.Add(origin);
            }
            else
            {
                LogSkipped(_log, FrameAncestorsKey);
            }
        }

        var proxies = new List<IPNetwork>();
        foreach (var value in Split(rows.GetValueOrDefault(TrustedProxiesKey)))
        {
            if (CheckProxy(value, out var network) is null)
            {
                proxies.Add(network);
            }
            else
            {
                LogSkipped(_log, TrustedProxiesKey);
            }
        }

        Uri? saved = null;
        if (rows.GetValueOrDefault(PublicUrlKey) is { Length: > 0 } text && PublicUrl.TryParse(text, out var url) is null)
        {
            saved = url;
        }

        Uri? previous = rows.GetValueOrDefault(PreviousPublicUrlKey) is { Length: > 0 } old && PublicUrl.TryParse(old, out var before) is null
            ? before
            : null;

        _publicUrl.UseSaved(saved);
        _state = Build(ancestors, proxies, previous);
    }

    /// <summary>
    /// Checks a site that may frame Rigging, as typed: a bare https origin (http only for this computer), no wildcard,
    /// path, <c>'self'</c> or other CSP keyword. Returns what's wrong, or null with the origin as it's stored and compared.
    /// </summary>
    public static string? CheckFrameAncestor(string? value, out string origin)
    {
        origin = string.Empty;
        var text = value?.Trim() ?? string.Empty;
        if (text.Length == 0)
        {
            return "Enter a site's address, like https://homeport.example.com.";
        }

        if (text.Contains('*', StringComparison.Ordinal))
        {
            return "Wildcards aren't allowed. Add each site's own address.";
        }

        if (text.Contains('\'', StringComparison.Ordinal) || !text.Contains("://", StringComparison.Ordinal))
        {
            return "Use a site's address, like https://homeport.example.com, not a keyword.";
        }

        try
        {
            origin = SecurityHeaders.NormalizeOrigin(text);
        }
        catch (InvalidOperationException)
        {
            return "Use only a site's address, like https://homeport.example.com, with no path.";
        }

        var uri = new Uri(origin);
        if (uri.Scheme != Uri.UriSchemeHttps && !uri.IsLoopback)
        {
            origin = string.Empty;
            return "Use https. Only a site on this computer (http://localhost) may use http.";
        }

        return null;
    }

    /// <summary>
    /// Checks a trusted proxy, as typed: an address or a CIDR range no wider than /8 (IPv4) or /32 (IPv6). Returns what's
    /// wrong, or null with the network.
    /// </summary>
    public static string? CheckProxy(string? value, out IPNetwork network)
    {
        var text = value?.Trim() ?? string.Empty;
        if (TrustedProxies.TryParseEntry(text, out network) is { } problem)
        {
            return text.Length == 0 ? "Enter your proxy's address, like 172.18.0.2, or its range, like 172.18.0.0/16." : $"'{text}' {problem}";
        }

        var v4 = network.BaseAddress.AddressFamily == AddressFamily.InterNetwork;
        var min = v4 ? MinIPv4Prefix : MinIPv6Prefix;
        if (network.PrefixLength < min)
        {
            return $"{network} is too wide: anyone in it could claim to be any client, and get past the local-only rules. " +
                $"Use your proxy's own address, or a range of /{min} or narrower.";
        }

        var publicLimit = v4 ? PublicIPv4Prefix : PublicIPv6Prefix;
        var range = network;
        var local = SignInSettings.DefaultLocalNetworks.Any(n => n.PrefixLength <= range.PrefixLength && n.Contains(range.BaseAddress));
        if (network.PrefixLength < publicLimit && !local)
        {
            return $"{network} is a wide public range: anyone in it could claim to be on your network and use the local account. " +
                $"Use your proxy's own address, or a public range of /{publicLimit} or narrower.";
        }

        return null;
    }

    public Task<HostingResult> AddFrameAncestorAsync(string? value, Actor actor, string? sessionId, CancellationToken ct)
    {
        if (CheckFrameAncestor(value, out var origin) is { } problem)
        {
            return Task.FromResult(new HostingResult(HostingOutcome.Refused, problem));
        }

        return ChangeListAsync(FrameAncestorsKey, origin, add: true, actor, sessionId,
            "settings.hosting.frame-ancestor.added", $"{origin} may show Rigging in a frame", ct);
    }

    public Task<HostingResult> RemoveFrameAncestorAsync(string? value, Actor actor, CancellationToken ct)
    {
        if (CheckFrameAncestor(value, out var origin) is not null)
        {
            return Task.FromResult(new HostingResult(HostingOutcome.Unchanged));
        }

        return ChangeListAsync(FrameAncestorsKey, origin, add: false, actor, null,
            "settings.hosting.frame-ancestor.removed", $"{origin} may no longer show Rigging in a frame", ct);
    }

    public Task<HostingResult> AddTrustedProxyAsync(string? value, Actor actor, string? sessionId, CancellationToken ct)
    {
        if (CheckProxy(value, out var network) is { } problem)
        {
            return Task.FromResult(new HostingResult(HostingOutcome.Refused, problem));
        }

        if (string.Equals(_config[$"{SignInSettings.Section}:ClientAddressFrom"]?.Trim(), "connection", StringComparison.OrdinalIgnoreCase))
        {
            return Task.FromResult(new HostingResult(HostingOutcome.Refused,
                $"The server's settings say no proxy is used ({SignInSettings.Section}:ClientAddressFrom is 'connection'). Change that there first."));
        }

        return ChangeListAsync(TrustedProxiesKey, network.ToString(), add: true, actor, sessionId,
            "settings.hosting.trusted-proxy.added", $"client addresses forwarded by {network} are believed", ct);
    }

    public Task<HostingResult> RemoveTrustedProxyAsync(string? value, Actor actor, CancellationToken ct)
    {
        if (CheckProxy(value, out var network) is not null)
        {
            return Task.FromResult(new HostingResult(HostingOutcome.Unchanged));
        }

        return ChangeListAsync(TrustedProxiesKey, network.ToString(), add: false, actor, null,
            "settings.hosting.trusted-proxy.removed", $"client addresses forwarded by {network} are no longer believed", ct);
    }

    /// <summary>
    /// Saves Rigging's public address, or with an empty value goes back to the one in the server's settings. Either way
    /// the address in effect changes, so it needs a fresh confirmation. The one in effect before is kept for an undo.
    /// </summary>
    public async Task<HostingResult> SetPublicAddressAsync(string? value, Actor actor, string? sessionId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        Uri? saved = null;
        if (!string.IsNullOrWhiteSpace(value))
        {
            if (PublicUrl.TryParse(value, out var parsed) is { } problem)
            {
                return new(HostingOutcome.Refused, $"The address {problem}");
            }

            saved = parsed;
        }

        await _gate.WaitAsync(ct);
        try
        {
            var before = _publicUrl.Base;
            var after = saved ?? _publicUrl.Compose;
            if (Same(saved, _publicUrl.Saved))
            {
                return new(HostingOutcome.Unchanged);
            }

            // Sign-in through a provider sends people back to this address: with none, it stops at once.
            if (after is null && _signIn.Providers.Values.FirstOrDefault(p => p.Enabled) is { } provider)
            {
                return new(HostingOutcome.Refused,
                    $"Sign-in with {provider.Name} is on, and it sends people back to Rigging's public address, so the address can't be cleared. " +
                    "Turn that provider off on Settings > Sign-in first, or save a new address instead.");
            }

            if (!_stepUp.IsFresh(sessionId))
            {
                return new(HostingOutcome.NeedsStepUp);
            }

            // From here on nothing is cancelled: a closed tab mustn't stop a change half way, or the cache after it.
            await using var scope = _scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var details = $"changed from {Text(before)} to {Text(after)}" + (saved is null ? " (the server's setting)" : string.Empty);
            await HomePortSettings.WriteAsync(db, PublicUrlKey, s => s.Value = saved?.AbsoluteUri,
                actor.Name, actor.Address, "settings.hosting.public-url", details, CancellationToken.None);
            if (!Same(before, after))
            {
                // The undo goes back to the address in effect just before, or offers none after a change from "not set".
                await HomePortSettings.WriteAsync(db, PreviousPublicUrlKey, s => s.Value = before?.AbsoluteUri,
                    actor.Name, actor.Address, "settings.hosting.public-url.previous",
                    before is null ? "no address to go back to" : $"kept {before.AbsoluteUri} for undo", CancellationToken.None);
            }

            await LoadAsync(CancellationToken.None);
            await AlertAsync(new("public-url-changed", $"{actor.Name} changed Rigging's public address from {Text(before)} to {Text(after)}.", actor.Name), CancellationToken.None);
            return new(HostingOutcome.Saved);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>What depends on the public address, to show before it changes to <paramref name="to"/>.</summary>
    public async Task<IReadOnlyList<string>> PublicAddressEffectsAsync(Uri to, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(to);
        var effects = new List<string>();
        foreach (var provider in _signIn.Providers.Values.Where(p => p.Enabled).OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase))
        {
            effects.Add($"Sign-in with {provider.Name} sends people back to {new Uri(to, provider.CallbackPath).AbsoluteUri}. " +
                $"Add that redirect URI at {provider.Name} first, or that sign-in stops working.");
        }

        if (string.IsNullOrWhiteSpace(_config["Rigging:Agents:PublicUrl"]))
        {
            effects.Add($"Pairing commands for new hosts use {to.AbsoluteUri}. Hosts already paired keep the address they were paired with.");
        }

        effects.Add($"AI agents (MCP) and API clients reach Rigging at {to.AbsoluteUri}.");
        await using var scope = _scopes.CreateAsyncScope();
        if (await HomePortSettings.GetUrlTextAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), ct) is not null)
        {
            effects.Add("HomePort opens Rigging's tab at the address it was given. Change Rigging's address in HomePort too.");
        }

        if (to.Scheme != Uri.UriSchemeHttps)
        {
            effects.Add("This address isn't https, so sign-in and everything after it would travel unencrypted.");
        }

        return effects;
    }

    private async Task<HostingResult> ChangeListAsync(
        string key, string value, bool add, Actor actor, string? sessionId, string action, string details, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        await _gate.WaitAsync(ct);
        try
        {
            // The list as stored now, read inside the gate, not the cache: what's saved here is never lost to a stale copy.
            await LoadAsync(CancellationToken.None);
            var entries = key == FrameAncestorsKey ? _state.Ancestors : _state.Proxies;
            var existing = entries.FirstOrDefault(e => e.Value == value);
            if (add ? existing is not null : existing is null)
            {
                return new(HostingOutcome.Unchanged);
            }

            if (!add && existing!.FromCompose)
            {
                return new(HostingOutcome.Refused,
                    $"{value} comes from the server's settings (Compose), so it can't be removed here. Remove it there and restart Rigging.");
            }

            if (add && entries.Count(e => !e.FromCompose) >= MaxEntries)
            {
                return new(HostingOutcome.Refused, $"Rigging keeps up to {MaxEntries} here. Remove one first.");
            }

            if (add && !_stepUp.IsFresh(sessionId))
            {
                return new(HostingOutcome.NeedsStepUp);
            }

            // From here on nothing is cancelled: a closed tab mustn't stop a change half way, or the cache after it.
            await using (var scope = _scopes.CreateAsyncScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
                // Changed from the row as read inside the write transaction.
                await HomePortSettings.WriteAsync(db, key, s =>
                {
                    var saved = Split(s.Value).ToList();
                    saved.RemoveAll(v => v == value);
                    if (add)
                    {
                        saved.Add(value);
                    }

                    s.Value = saved.Count == 0 ? null : string.Join(' ', saved);
                }, actor.Name, actor.Address, action, details, CancellationToken.None);
            }

            await LoadAsync(CancellationToken.None);
            if (add)
            {
                await AlertAsync(new(action, $"{actor.Name}: {details}.", actor.Name), CancellationToken.None);
            }

            return new(HostingOutcome.Saved);
        }
        finally
        {
            _gate.Release();
        }
    }

    // The change is saved and audited; an alert that can't be raised doesn't undo it.
    private async Task AlertAsync(SecurityAlert alert, CancellationToken ct)
    {
        try
        {
            await _alerts.RaiseAsync(alert, ct);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            LogAlertFailed(_log, e, alert.Kind);
        }
    }

    public void Dispose() => _gate.Dispose();

    private State Build(IReadOnlyList<string> ancestors, IReadOnlyList<IPNetwork> proxies, Uri? previous)
    {
        List<HostingEntry> ancestorEntries =
        [
            .. _composeAncestors.Select(a => new HostingEntry(a, true)),
            .. ancestors.Where(a => !_composeAncestors.Contains(a)).Distinct(StringComparer.Ordinal).Select(a => new HostingEntry(a, false)),
        ];
        List<IPNetwork> networks = [.. _composeProxies, .. proxies.Where(p => !_composeProxies.Contains(p)).Distinct()];
        List<HostingEntry> proxyEntries = [.. networks.Select((n, i) => new HostingEntry(n.ToString(), i < _composeProxies.Count))];
        var csp = ancestorEntries.Count == 0 ? "'none'" : string.Join(' ', ancestorEntries.Select(e => e.Value));
        return new(ancestorEntries, csp, proxyEntries, networks, previous);
    }

    private static string[] Split(string? value) =>
        (value ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static bool Same(Uri? a, Uri? b) => string.Equals(a?.AbsoluteUri, b?.AbsoluteUri, StringComparison.Ordinal);

    private static string Text(Uri? uri) => uri?.AbsoluteUri ?? "not set";

    [LoggerMessage(Level = LogLevel.Warning, Message = "A saved value in {Key} isn't allowed any more and is ignored. Remove it on Settings › Address and framing.")]
    private static partial void LogSkipped(ILogger logger, string key);

    [LoggerMessage(Level = LogLevel.Error, Message = "The security alert {Kind} couldn't be raised. The change is saved and audited.")]
    private static partial void LogAlertFailed(ILogger logger, Exception exception, string kind);
}

/// <summary>A change that widens who Rigging trusts, for the admins to hear about.</summary>
public sealed record SecurityAlert(string Kind, string Summary, string Actor);

/// <summary>
/// Raises security alerts. Until FEAT-008's alerts land this does nothing: the change it reports is already in the
/// audit log. Replace the registration with the real sender then.
/// </summary>
public interface ISecurityAlerts
{
    Task RaiseAsync(SecurityAlert alert, CancellationToken ct);
}

internal sealed class NoSecurityAlerts : ISecurityAlerts
{
    public Task RaiseAsync(SecurityAlert alert, CancellationToken ct) => Task.CompletedTask;
}
