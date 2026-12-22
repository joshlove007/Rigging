namespace Rigging.Web.Hosting;

/// <summary>
/// A data folder Rigging can't make private (<c>DataSetup.OwnerOnlyDirectory</c>) ends the process with its message on
/// stderr and exit code 1, not a crash with a stack trace. The message already says how to fix it.
/// </summary>
internal static class StartupErrors
{
    public static async Task<int> RunAsync(Func<Task<int>> command)
    {
        ArgumentNullException.ThrowIfNull(command);
        try
        {
            return await command();
        }
        catch (InvalidOperationException e) when (IsDataFolderProblem(e))
        {
            await Console.Error.WriteLineAsync(e.Message);
            return 1;
        }
    }

    /// <summary>Runs a startup step; false (after printing the message) when the data folder is the problem.</summary>
    public static async Task<bool> TryAsync(Action step)
    {
        ArgumentNullException.ThrowIfNull(step);
        return await RunAsync(() =>
        {
            step();
            return Task.FromResult(0);
        }) == 0;
    }

    private static bool IsDataFolderProblem(InvalidOperationException e) =>
        e.InnerException is UnauthorizedAccessException or IOException;
}
