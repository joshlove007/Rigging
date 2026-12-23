using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Rigging.Tests;

/// <summary>Runs the control plane in-process with its own throwaway data folder.</summary>
public sealed class RiggingFactory : WebApplicationFactory<Program>
{
    public string DataPath { get; } = Path.Combine(Path.GetTempPath(), "rigging-tests", Guid.NewGuid().ToString("N"));

    // In-process requests have no client address, so the break-glass admin's network rule is off unless a test sets it.
    protected override void ConfigureWebHost(IWebHostBuilder builder) =>
        builder.UseSetting("Rigging:DataPath", DataPath).UseSetting("Rigging:SignIn:LocalNetworks", "any");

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
