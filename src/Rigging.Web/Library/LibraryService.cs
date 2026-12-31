using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Status;

namespace Rigging.Web.Library;

public sealed record LibraryHost(string HostId, string HostName);

/// <summary>The connected hosts whose Arcane is set up, and why others aren't.</summary>
public sealed record LibraryHosts(IReadOnlyList<LibraryHost> Hosts, IReadOnlyList<string> Notes);

/// <summary>Installs the bundled recipes, and admins' own compose files, through a host's Arcane, audited.</summary>
internal sealed class LibraryService(
    IServiceScopeFactory scopes, AgentConnections agents, Hosts hosts, StatusService status, IConfirmCheck confirm, DirectoryRecipe directory,
    TimeProvider time)
{
    internal TimeSpan PollEvery { get; init; } = TimeSpan.FromSeconds(2);

    public async Task<LibraryHosts> FindHostsAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var list = await hosts.ListAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), ct);
        var ready = new List<LibraryHost>();
        var notes = new List<string>();
        foreach (var host in list.Where(h => h.Connected))
        {
            try
            {
                var probe = await agents.AskAsync<LibraryDeployResult>(host.Id, AgentOps.LibraryDeploy, new LibraryDeployArgs(), ct);
                if (probe.Configured)
                {
                    ready.Add(new(host.Id, host.Name));
                }
                else
                {
                    notes.Add($"{host.Name}: {probe.Message}");
                }
            }
            catch (AgentCallException e)
            {
                notes.Add($"{host.Name}: {AgentMessages.Describe(e.Code)}");
            }
        }

        if (!list.Any(h => h.Connected))
        {
            notes.Add("No agent is connected. Add or start one on Hosts.");
        }

        return new(ready, notes);
    }

    /// <summary>Asks a host's agent what a pasted compose file would do. Changes nothing.</summary>
    public async Task<ComposeCheck> CheckComposeAsync(string hostId, string project, string yaml, string env, CancellationToken ct)
    {
        var (args, problem) = await SealAsync(hostId, project, yaml, env, ct);
        if (args is null)
        {
            return new(true, [], [], Message: problem);
        }

        try
        {
            return await agents.AskAsync<ComposeCheck>(hostId, AgentOps.ComposeCheck, args, ct);
        }
        catch (AgentCallException e)
        {
            return new(true, [], [], Message: AgentMessages.Describe(e.Code));
        }
    }

    /// <summary>
    /// Deploys the compose file as checked (<paramref name="plan"/>) and follows it, like <see cref="InstallAsync"/>. One
    /// that runs a tunnel or remote-access client opens a way in, so it asks to confirm it's you and is audited as a tunnel.
    /// </summary>
    public async Task<LibraryDeployResult> DeployComposeAsync(
        string hostId, string project, string yaml, string env, string plan, Actor actor, string? sessionId,
        Action<LibraryDeployResult>? progress, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        LibraryDeployResult Refused(string message) => new(true, LibraryStates.Refused, Message: message);
        var (args, problem) = await SealAsync(hostId, project, yaml, env, ct);
        if (args is null)
        {
            return Refused(problem!);
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if (await hosts.GetAsync(db, hostId, ct) is not { } host)
        {
            return Refused("There's no such host.");
        }

        // Asked here, not taken from the page: whether this file opens a way in is the agent's to say.
        ComposeCheck check;
        try
        {
            check = await agents.AskAsync<ComposeCheck>(hostId, AgentOps.ComposeCheck, args, ct);
        }
        catch (AgentCallException e)
        {
            return Refused(AgentMessages.Describe(e.Code));
        }

        if (check.Plan != plan)
        {
            return Refused(check.Message ?? "Something changed since you checked it. Check it again.");
        }

        if (check.OpensWayIn && !await confirm.AllowsAsync(sessionId, ConfirmGroup.Installs, ct))
        {
            return Refused("Confirm it's you first.");
        }

        var action = check.OpensWayIn ? TunnelService.Action : "library.compose";

        // Never the file or the .env: either can hold passwords.
        var what = $"{project} from a compose file ({plan[..Math.Min(plan.Length, 15)]}), {AgentAudit.Agent(host.Name, host.Id)}";
        AgentAudit.Add(db, time, actor.Name, action, what, actor.Address);
        await db.SaveChangesAsync(ct);

        LibraryDeployResult result;
        try
        {
            result = await agents.AskAsync<LibraryDeployResult>(hostId, AgentOps.ComposeDeploy, args with { Plan = plan }, ct);
        }
        catch (AgentCallException e)
        {
            result = Refused(AgentMessages.Describe(e.Code));
        }

        result = await FollowAsync(hostId, result, progress, ct);
        AgentAudit.Add(db, time, actor.Name, $"{action}.result", $"{what}: {result.State}. {result.Message}", actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
        status.MarkStale();
        return result;
    }

    private async Task<(ComposeArgs? Args, string? Problem)> SealAsync(string hostId, string project, string yaml, string env, CancellationToken ct)
    {
        if (!LibraryRules.IsProjectName(project))
        {
            return (null, "Use a lowercase name: letters, numbers, - and _, starting with a letter.");
        }

        if (yaml.Length > ComposeArgs.MaxText || env.Length > ComposeArgs.MaxText)
        {
            return (null, $"A compose file or .env may be at most {ComposeArgs.MaxText:N0} characters.");
        }

        var (document, unreadable) = ComposeYaml.ToDocument(yaml);
        if (document is null)
        {
            return (null, unreadable);
        }

        if (document.Length > ComposeArgs.MaxDocument)
        {
            return (null, "That file is too large once its repeated parts (anchors) are written out.");
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        const string cantSeal = "This host's agent can't receive files from the UI. Update it and pair it again.";
        var sealingKey = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId && !h.Removed).Select(h => h.AgentSealingKey)
            .FirstOrDefaultAsync(ct);
        if (sealingKey is not { } key || !SealedSecrets.IsSupported)
        {
            return (null, cantSeal);
        }

        try
        {
            var box = SealedSecrets.Seal(key, JsonSerializer.Serialize(new ComposeSource(document, env)), ComposeArgs.Context(hostId));
            return (new ComposeArgs(project, box), null);
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException)
        {
            return (null, cantSeal);
        }
    }

    internal async Task<LibraryDeployResult> FollowAsync(
        string hostId, LibraryDeployResult result, Action<LibraryDeployResult>? progress, CancellationToken ct)
    {
        progress?.Invoke(result);
        while (result is { State: LibraryStates.Deploying, Code: { } code })
        {
            await Task.Delay(PollEvery, ct);
            try
            {
                result = await agents.AskAsync<LibraryDeployResult>(hostId, AgentOps.LibraryDeploy, new LibraryDeployArgs(Code: code), ct);
                progress?.Invoke(result);
            }
            catch (AgentCallException)
            {
                // The agent dropped for a moment; the next round asks again.
            }
        }

        return result;
    }

    /// <summary>
    /// Installs a recipe as a new project and follows it until it's running or failed, reporting each state to
    /// <paramref name="progress"/>.
    /// </summary>
    public async Task<LibraryDeployResult> InstallAsync(
        string hostId, string recipeId, string project, int port, Actor actor, Action<LibraryDeployResult>? progress,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        LibraryDeployResult Refused(string message) => new(true, LibraryStates.Refused, Message: message);
        if (Recipe.All.FirstOrDefault(r => r.Id == recipeId) is not { } recipe)
        {
            return Refused("There's no such app in the Library.");
        }

        if (!LibraryRules.IsProjectName(project) || port is < 1 or > 65535)
        {
            return Refused("Use a lowercase project name and a port from 1 to 65535.");
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if (await hosts.GetAsync(db, hostId, ct) is not { } host)
        {
            return Refused("There's no such host.");
        }

        var what = $"{recipe.Id} as {project} on port {port}, {AgentAudit.Agent(host.Name, host.Id)}";
        return await DeployRecipeAsync(db, host.Id, project, recipe.Compose(project, port), what, actor, progress, ct);
    }

    /// <summary>
    /// Installs SHIP Directory and follows it, like <see cref="InstallAsync"/>. It makes the place every sign-in is checked
    /// against, under a name that can't change, so it asks to confirm it's you (OwnWaters contract C28).
    /// </summary>
    public async Task<LibraryDeployResult> InstallDirectoryAsync(
        string hostId, string realm, string firstUser, int? ldap, int ldaps, Actor actor, string? sessionId,
        Action<LibraryDeployResult>? progress, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        LibraryDeployResult Refused(string message) => new(true, LibraryStates.Refused, Message: message);
        if (!await confirm.AllowsAsync(sessionId, ConfirmGroup.Installs, ct))
        {
            return Refused("Confirm it's you first.");
        }

        if (directory.Image is null)
        {
            return Refused("SHIP Directory isn't released yet, so it can't be installed.");
        }

        if (!DirectoryRecipe.IsRealm(realm) || !DirectoryRecipe.IsFirstUser(firstUser) || !DirectoryRecipe.ArePorts(ldap, ldaps))
        {
            return Refused("Check the directory name, the user name and the ports.");
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if (await hosts.GetAsync(db, hostId, ct) is not { } host)
        {
            return Refused("There's no such host.");
        }

        var ports = ldap is null ? $"port {ldaps}" : $"ports {ldap} and {ldaps}";
        var what = $"{DirectoryRecipe.Project} for {realm}, first user {firstUser}, {ports}, "
            + AgentAudit.Agent(host.Name, host.Id);
        return await DeployRecipeAsync(
            db, host.Id, DirectoryRecipe.Project, directory.Compose(realm, firstUser, ldap, ldaps), what, actor, progress, ct);
    }

    private async Task<LibraryDeployResult> DeployRecipeAsync(
        RiggingDb db, string hostId, string project, string compose, string what, Actor actor,
        Action<LibraryDeployResult>? progress, CancellationToken ct)
    {
        LibraryDeployResult Refused(string message) => new(true, LibraryStates.Refused, Message: message);
        AgentAudit.Add(db, time, actor.Name, "library.install", what, actor.Address);
        await db.SaveChangesAsync(ct);

        LibraryDeployResult result;
        try
        {
            result = await agents.AskAsync<LibraryDeployResult>(hostId, AgentOps.LibraryDeploy,
                new LibraryDeployArgs(project, compose, LibraryRules.Hash(compose)), ct);
        }
        catch (AgentCallException e)
        {
            result = Refused(AgentMessages.Describe(e.Code));
        }

        // An older agent would only record a plan to approve on the host.
        if (result.State == "pending")
        {
            result = Refused(AgentMessages.Describe(Contracts.Channel.ChannelErrors.OpNotAllowed));
        }

        result = await FollowAsync(hostId, result, progress, ct);

        AgentAudit.Add(db, time, actor.Name, "library.install.result", $"{what}: {result.State}. {result.Message}", actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
        status.MarkStale();
        return result;
    }
}
