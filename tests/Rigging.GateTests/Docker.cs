using System.Diagnostics;
using System.Text;

namespace Rigging.GateTests;

/// <summary>The docker CLI, for the throwaway <c>rigging-test-*</c> containers of these tests and nothing else.</summary>
internal static class Docker
{
    public sealed record Result(int ExitCode, string Output, string Error);

    public static async Task<Result> RunAsync(IEnumerable<string> arguments, string? input = null, TimeSpan? timeout = null)
    {
        var start = new ProcessStartInfo("docker")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = input is not null,
            UseShellExecute = false,
        };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using var process = Process.Start(start) ?? throw new InvalidOperationException("docker didn't start");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (input is not null)
        {
            await process.StandardInput.WriteAsync(input);
            process.StandardInput.Close();
        }

        using var cts = new CancellationTokenSource(timeout ?? TimeSpan.FromMinutes(5));
        try
        {
            await process.WaitForExitAsync(cts.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException("docker " + string.Join(' ', start.ArgumentList) + " took too long");
        }

        return new Result(process.ExitCode, (await output).Trim(), (await error).Trim());
    }

    /// <summary>Runs docker and fails with its error output unless it exits with 0.</summary>
    public static async Task<string> CheckedAsync(params string[] arguments) => await CheckedWithInputAsync(null, arguments);

    public static async Task<string> CheckedWithInputAsync(string? input, params string[] arguments)
    {
        var result = await RunAsync(arguments, input);
        return result.ExitCode == 0
            ? result.Output
            : throw new InvalidOperationException($"docker {arguments.FirstOrDefault()} failed ({result.ExitCode}): {result.Error} {result.Output}");
    }

    public static async Task<bool> AvailableAsync()
    {
        try
        {
            return (await RunAsync(["version", "--format", "{{.Server.Os}}"], timeout: TimeSpan.FromSeconds(30))).ExitCode == 0;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    /// <summary>The container's log, for a failure message.</summary>
    public static async Task<string> LogsAsync(string container)
    {
        var result = await RunAsync(["logs", "--tail", "80", container]);
        var text = new StringBuilder(result.Output).AppendLine().Append(result.Error).ToString();
        return text.Length > 8000 ? text[^8000..] : text;
    }
}
