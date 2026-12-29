using Rigging.Contracts;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Status;

namespace Rigging.Web.Library;

public sealed record LibraryHost(string HostId, string HostName);

/// <summary>The connected hosts whose Arcane is set up, and why others aren't.</summary>
public sealed record LibraryHosts(IReadOnlyList<LibraryHost> Hosts, IReadOnlyList<string> Notes);

/// <summary>Installs the bundled recipes through a host's Arcane, audited.</summary>
public sealed class LibraryService(
    IServiceScopeFactory scopes, AgentConnections agents, Hosts hosts, StatusService status, TimeProvider time)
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

        var compose = recipe.Compose(project, port);
        var what = $"{recipe.Id} as {project} on port {port}, {AgentAudit.Agent(host.Name, host.Id)}";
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

        AgentAudit.Add(db, time, actor.Name, "library.install.result", $"{what}: {result.State}. {result.Message}", actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
        status.MarkStale();
        return result;
    }
}
