using Rigging.Agent;

namespace Rigging.Tests.AgentInventory;

/// <summary>Tests that change or read <c>DOCKER_HOST</c> run on their own, so they never see each other's value.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class DockerHostGroup
{
    public const string Name = "DOCKER_HOST";
}

[Collection(DockerHostGroup.Name)]
public sealed class AgentCliTests
{
    [Fact]
    public async Task Cert_works_even_when_DOCKER_HOST_is_unusable()
    {
        var saved = Environment.GetEnvironmentVariable("DOCKER_HOST");
        Environment.SetEnvironmentVariable("DOCKER_HOST", "tcp://192.0.2.1:2375");
        try
        {
            // facts needs Docker and refuses the remote DOCKER_HOST (1); cert doesn't touch Docker, so it gets as far
            // as checking its own arguments (2 for a bad host).
            Assert.Equal(1, await AgentProgram.Main(["facts"]));
            Assert.Equal(2, await AgentProgram.Main(["cert", "not a host!"]));
        }
        finally
        {
            Environment.SetEnvironmentVariable("DOCKER_HOST", saved);
        }
    }
}
