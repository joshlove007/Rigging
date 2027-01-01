using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Logbook;

namespace Rigging.Tests;

/// <summary>Runs the control plane in-process with its own throwaway data folder.</summary>
public sealed class RiggingFactory : WebApplicationFactory<Program>
{
    public string DataPath { get; } = Path.Combine(Path.GetTempPath(), "rigging-tests", Guid.NewGuid().ToString("N"));

    // In-process requests have no client address, so the break-glass admin's network rule is off unless a test sets it.
    // The Logbook sender doesn't run by itself here: its tests call it.
    protected override void ConfigureWebHost(IWebHostBuilder builder) =>
        builder.UseSetting("Rigging:DataPath", DataPath).UseSetting("Rigging:SignIn:LocalNetworks", "any")
            .ConfigureTestServices(services => services.AddSingleton(new LogbookTiming(Timeout.InfiniteTimeSpan)));

    public override async ValueTask DisposeAsync()
    {
        await base.DisposeAsync();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(DataPath, recursive: true);
        }
        catch (IOException)
        {
            // A file still open on Windows; the temp folder gets cleaned eventually.
        }
    }
}
