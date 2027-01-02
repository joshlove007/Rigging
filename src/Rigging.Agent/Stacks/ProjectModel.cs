namespace Rigging.Agent.Stacks;

/// <summary>One thing a service needs before it starts, as the checked config says it.</summary>
/// <param name="Restart">Compose restarts the service when this one is recreated.</param>
internal sealed record Dependency(string Service, string Condition, bool Restart = false, bool Required = true)
{
    public const string Started = "service_started";
    public const string Healthy = "service_healthy";
    public const string Completed = "service_completed_successfully";
}

/// <summary>
/// The one model of a project an update works from: what the checked config says each service needs (the implied ones,
/// from links and shared namespaces, included), and so which services are steps that run and end. Containers only say
/// what runs and what is mounted: their labels describe the project as it was when they were made.
/// </summary>
internal sealed class ProjectModel(IReadOnlyList<RenderedService> services)
{
    private readonly Dictionary<string, RenderedService> _services = services.ToDictionary(s => s.Name, StringComparer.Ordinal);

    public RenderedService? Find(string service) => _services.GetValueOrDefault(service);

    public IReadOnlyList<Dependency> Needs(string service) => Find(service)?.Needs ?? [];

    /// <summary>Something waits for it to finish, so it's meant to end. Anything else is meant to stay up.</summary>
    public bool IsStep(string service) =>
        services.Any(s => s.Needs.Any(n => n.Service == service && n.Condition == Dependency.Completed));

    /// <summary>
    /// A step that everything needing it, whether to have ended, started or be healthy, says it can do without
    /// ("required: false").
    /// </summary>
    public bool IsOptional(string service) => IsStep(service) &&
        !services.Any(s => s.Needs.Any(n => n.Service == service && n.Required));

    /// <summary>
    /// The steps that have to finish before this one starts: any awaited to have ended by it, or by anything it needs in
    /// any way, however far back.
    /// </summary>
    public IReadOnlySet<string> StepsBefore(string service)
    {
        var steps = new HashSet<string>(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal) { service };
        var left = new Stack<string>([service]);
        while (left.TryPop(out var next))
        {
            foreach (var need in Needs(next))
            {
                if (need.Condition == Dependency.Completed)
                {
                    steps.Add(need.Service);
                }

                if (seen.Add(need.Service))
                {
                    left.Push(need.Service);
                }
            }
        }

        return steps;
    }

    /// <summary>
    /// The services to start once recreated: those that were running, and each recreated step that something running,
    /// or about to be, waits to have finished.
    /// </summary>
    public HashSet<string> ToStart(IReadOnlySet<string> running, IReadOnlySet<string> recreated)
    {
        var start = running.Where(recreated.Contains).ToHashSet(StringComparer.Ordinal);
        start.UnionWith(running.SelectMany(StepsBefore).Where(recreated.Contains));
        return start;
    }

    /// <summary>Those of the project's services that are wanted, each after what it needs.</summary>
    public IReadOnlyList<string> InOrder(IReadOnlySet<string> wanted)
    {
        var order = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        void Visit(string name)
        {
            if (!seen.Add(name))
            {
                return;
            }

            foreach (var need in Needs(name))
            {
                Visit(need.Service);
            }

            if (wanted.Contains(name))
            {
                order.Add(name);
            }
        }

        foreach (var name in _services.Keys.Order(StringComparer.Ordinal))
        {
            Visit(name);
        }

        return order;
    }
}
