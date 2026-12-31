namespace Rigging.Agent;

/// <summary>Something the agent won't or couldn't do, with a sentence that's safe to show (no secrets, no raw answers).</summary>
internal sealed class AgentRefusal : Exception
{
    public AgentRefusal()
    {
    }

    public AgentRefusal(string message) : base(message)
    {
    }

    public AgentRefusal(string message, Exception innerException) : base(message, innerException)
    {
    }
}
