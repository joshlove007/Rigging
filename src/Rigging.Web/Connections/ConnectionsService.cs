using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.HomePort;
using Rigging.Web.Settings;
using Rigging.Web.Status;

namespace Rigging.Web.Connections;

/// <summary>One host's Azure DNS and Arcane settings, as its agent reports them.</summary>
/// <param name="Problem">Why they couldn't be read, or null.</param>
public sealed record HostConnections(
    string HostId, string HostName, bool Connected, AgentSettingsView? Settings, string? Problem);

/// <summary>HomePort as Rigging knows it. The token is write-only.</summary>
public sealed record HomePortConnectionStatus(string? Url, bool TokenSet)
{
    public bool Configured => Url is not null && TokenSet;
}

public sealed record ConnectionsOverview(HomePortConnectionStatus HomePort, IReadOnlyList<HostConnections> Hosts);

/// <summary>
/// The connections Rigging uses: HomePort (stored here) and Azure DNS and Arcane (stored by each host's agent).
/// Secrets for an agent are sealed to its key and never stored or logged here.
/// </summary>
public sealed class ConnectionsService(
    IServiceScopeFactory scopes, AgentConnections agents, Hosts hosts, IDataProtectionProvider protection,
    StatusService status, TimeProvider time)
{
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(45);

    public async Task<ConnectionsOverview> GetAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var homePort = new HomePortConnectionStatus(
            await HomePortSettings.GetUrlTextAsync(db, ct), await HomePortSettings.HasTokenAsync(db, ct));
        var list = await hosts.ListAsync(db, ct);
        return new(homePort, await Task.WhenAll(list.Select(h => ReadAsync(h, ct))));
    }

    public async Task<HostConnections> GetHostAsync(string hostId, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        return await hosts.GetAsync(db, hostId, ct) is { } host
            ? await ReadAsync(host, ct)
            : new(hostId, "", false, null, "There's no such host.");
    }

    /// <summary>
    /// Saves Azure DNS settings on the host's agent. Send only what was typed: an empty field falls back to the agent's
    /// environment. A null <paramref name="clientSecret"/> keeps the saved one.
    /// </summary>
    public Task<SettingsResult> SaveDnsAsync(
        string hostId, DnsSettingsInput input, string? clientSecret, bool clearSecret, Actor actor, CancellationToken ct) =>
        SaveAsync(hostId, new SettingsArgs(SettingsSections.Dns, Dns: input, ClearSecret: clearSecret), clientSecret, actor,
            "settings.dns", $"zone {input.Zone ?? "from the environment"}", ct);

    /// <summary>Signs in to Azure and reads the zone, with these values or, when null, the ones in effect.</summary>
    public Task<SettingsResult> TestDnsAsync(string hostId, DnsSettingsInput? input, string? clientSecret, CancellationToken ct) =>
        TestAsync(hostId, new SettingsArgs(SettingsSections.Dns, Dns: input), clientSecret, ct);

    /// <summary>Saves Arcane's address, environment and API key on the host's agent. A null key keeps the saved one.</summary>
    public Task<SettingsResult> SaveArcaneAsync(
        string hostId, ArcaneSettingsInput input, string? apiKey, bool clearKey, Actor actor, CancellationToken ct) =>
        SaveAsync(hostId, new SettingsArgs(SettingsSections.Arcane, Arcane: input, ClearSecret: clearKey), apiKey, actor,
            "settings.arcane", $"address {Loggable(input.Url)}", ct);

    // A typed address may carry a password, so only its scheme, host and port are recorded.
    private static string Loggable(string? url) =>
        string.IsNullOrWhiteSpace(url) ? "from the environment"
        : Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri) && uri.Host.Length > 0 ? $"{uri.Scheme}://{uri.Authority}"
        : "not a web address";

    public Task<SettingsResult> TestArcaneAsync(string hostId, ArcaneSettingsInput? input, string? apiKey, CancellationToken ct) =>
        TestAsync(hostId, new SettingsArgs(SettingsSections.Arcane, Arcane: input), apiKey, ct);

    /// <summary>Saves HomePort's address and token; a null token keeps the saved one.</summary>
    public async Task<ServiceResult> SaveHomePortAsync(
        string? url, string? token, bool clearToken, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (!string.IsNullOrWhiteSpace(url) && !HomePortSettings.TryParseUrl(url, out _))
        {
            return new(false, "HomePort's address must be an http or https address.");
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        // The token goes to the address it was entered for, so a new address needs it entered again.
        if (string.IsNullOrWhiteSpace(token) && !clearToken && await HomePortSettings.HasTokenAsync(db, ct)
            && HomePortSettings.TryParseUrl(url, out var next)
            && (!HomePortSettings.TryParseUrl(await HomePortSettings.GetUrlTextAsync(db, ct), out var previous)
                || next!.GetLeftPart(UriPartial.Authority) != previous!.GetLeftPart(UriPartial.Authority)))
        {
            return new(false, "Enter the HomePort token again: it's only sent to the address it was saved with.");
        }

        await HomePortSettings.SetUrlAsync(db, url, actor.Name, actor.Address, ct);
        if (!string.IsNullOrWhiteSpace(token) || clearToken)
        {
            await HomePortSettings.SetTokenAsync(db, protection, clearToken ? null : token, actor.Name, actor.Address, ct);
        }

        status.MarkStale();
        return new(true, "Saved.");
    }

    /// <summary>Reads HomePort's gate apps and tabs, with these values or the saved ones.</summary>
    public async Task<ServiceResult> TestHomePortAsync(string? url, string? token, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var saved = await HomePortSettings.GetAsync(db, protection, ct);
        var target = saved.Url;
        if (!string.IsNullOrWhiteSpace(url))
        {
            if (!HomePortSettings.TryParseUrl(url, out target))
            {
                return new(false, "HomePort's address must be an http or https address.");
            }

            // The saved token only goes to the saved address.
            if (string.IsNullOrWhiteSpace(token) && target!.GetLeftPart(UriPartial.Authority) != saved.Url?.GetLeftPart(UriPartial.Authority))
            {
                return new(false, "Enter the token to test a different address.");
            }
        }

        if (target is null)
        {
            return new(false, "Enter HomePort's address.");
        }

        var client = scope.ServiceProvider.GetRequiredService<HomePortClient>();
        var snapshot = await client.FetchAsync(target, string.IsNullOrWhiteSpace(token) ? saved.Token ?? "" : token.Trim(), ct);
        var (ok, sentence) = HomePortCheck.Describe(snapshot);
        return new(ok, sentence);
    }

    private async Task<HostConnections> ReadAsync(HostSummary host, CancellationToken ct)
    {
        if (!agents.IsConnected(host.Id))
        {
            return new(host.Id, host.Name, false, null, AgentMessages.Describe(ChannelErrors.NotConnected));
        }

        try
        {
            return new(host.Id, host.Name, true,
                await agents.AskAsync<AgentSettingsView>(host.Id, AgentOps.SettingsGet, null, ct), null);
        }
        catch (AgentCallException e)
        {
            return new(host.Id, host.Name, true, null, AgentMessages.Describe(e.Code));
        }
    }

    private async Task<SettingsResult> SaveAsync(
        string hostId, SettingsArgs args, string? secret, Actor actor, string action, string what, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var (sealedArgs, host, problem) = await SealAsync(db, hostId, args, secret, ct);
        if (problem is not null)
        {
            return new(false, problem);
        }

        // Audited before it's sent: an answer that gets lost must not leave a change unrecorded.
        var keyNote = secret is { Length: > 0 } ? ", secret replaced" : args.ClearSecret ? ", secret removed" : "";
        AgentAudit.Add(db, time, actor.Name, action, $"{what}{keyNote} on {AgentAudit.Agent(host!.Name, host.Id)}", actor.Address);
        await db.SaveChangesAsync(ct);
        try
        {
            var result = await agents.AskAsync<SettingsResult>(hostId, AgentOps.SettingsSet, sealedArgs, ct);
            if (!result.Ok)
            {
                AgentAudit.Add(db, time, actor.Name, $"{action}.refused", AgentAudit.Agent(host.Name, host.Id), actor.Address);
                await db.SaveChangesAsync(ct);
            }

            return result;
        }
        catch (AgentCallException e)
        {
            return new(false, AgentMessages.Describe(e.Code));
        }
    }

    private async Task<SettingsResult> TestAsync(string hostId, SettingsArgs args, string? secret, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var (sealedArgs, _, problem) = await SealAsync(db, hostId, args, secret, ct);
        if (problem is not null)
        {
            return new(false, problem);
        }

        try
        {
            return await agents.AskAsync<SettingsResult>(hostId, AgentOps.SettingsTest, sealedArgs, ct, TestTimeout);
        }
        catch (AgentCallException e)
        {
            return new(false, AgentMessages.Describe(e.Code));
        }
    }

    private static async Task<(SettingsArgs Args, HostSummary? Host, string? Problem)> SealAsync(
        RiggingDb db, string hostId, SettingsArgs args, string? secret, CancellationToken ct)
    {
        var host = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId && !h.Removed)
            .Select(h => new { h.Id, h.Name, h.AgentSealingKey }).FirstOrDefaultAsync(ct);
        if (host is null)
        {
            return (args, null, "There's no such host.");
        }

        var summary = new HostSummary(host.Id, host.Name, "", default, null, null, false);
        if (string.IsNullOrEmpty(secret))
        {
            return (args, summary, null);
        }

        const string cantSeal = "This host's agent can't receive secrets from the UI. Update it and pair it again.";
        if (host.AgentSealingKey is not { } key || !SealedSecrets.IsSupported)
        {
            return (args, summary, cantSeal);
        }

        try
        {
            var box = SealedSecrets.Seal(key, secret.Trim(), SettingsArgs.SecretContext(hostId, args.Section));
            return (args with { SealedSecret = box }, summary, null);
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException)
        {
            return (args, summary, cantSeal);
        }
    }
}
