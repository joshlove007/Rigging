using System.Text.Json;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Library;

/// <summary>
/// The <c>library.deploy</c> op: says whether Arcane is configured, records an install plan bound to its compose text,
/// and reports how a plan is doing. It never calls Arcane; only <see cref="PlanApproval"/> does.
/// </summary>
internal sealed class LibraryDeploy(LibraryPlans plans, ArcaneSettings arcane)
{
    public ChannelResponse Handle(LibraryDeployArgs args)
    {
        var problem = arcane.Problem();
        if (args.Code is { } code)
        {
            var plan = plans.Read(code);
            return Ok(new LibraryDeployResult(problem is null, plan?.State ?? LibraryStates.Expired, code, plan?.Message));
        }

        if (args is { Project: null, Compose: null, ComposeSha256: null })
        {
            return Ok(new LibraryDeployResult(problem is null, Message: problem));
        }

        if (!LibraryRules.IsProjectName(args.Project) || args.Compose is null || !LibraryRules.IsShowable(args.Compose))
        {
            return new ChannelResponse(false, Error: ChannelErrors.BadArgs);
        }

        if (LibraryRules.Hash(args.Compose) != args.ComposeSha256)
        {
            return new ChannelResponse(false, Error: LibraryRules.HashMismatch);
        }

        if (problem is not null)
        {
            return Ok(new LibraryDeployResult(false, Message: problem));
        }

        var made = plans.Request(args.Project!, args.Compose, args.ComposeSha256);
        return Ok(new LibraryDeployResult(true, made.State, made.Code));
    }

    private static ChannelResponse Ok(LibraryDeployResult result) =>
        new(true, JsonSerializer.SerializeToElement(result, RiggingJson.Options));
}
