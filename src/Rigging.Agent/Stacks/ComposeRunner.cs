using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace Rigging.Agent.Stacks;

/// <summary>How a Compose run ended. Its words may quote the project's settings, so they're never logged or shown.</summary>
internal sealed record ComposeResult(bool Ok, string Output, string Errors)
{
    public override string ToString() => Ok ? "ComposeResult (ok)" : "ComposeResult (failed)";
}

/// <summary>Runs the bundled Docker Compose. Tests swap in their own.</summary>
internal interface IComposeRunner
{
    /// <param name="input">What <c>-f -</c> reads, or null.</param>
    /// <param name="envFiles">Whether Compose may read the project folder's <c>.env</c>.</param>
    Task<ComposeResult> RunAsync(IReadOnlyList<string> arguments, string? input, bool envFiles, CancellationToken ct);
}

/// <summary>
/// The <c>docker-compose</c> binary in the agent image. It gets a clean environment: a compose file can name any
/// variable, and none of the agent's own must reach it. It talks to Docker where the agent does (the socket proxy).
/// </summary>
internal sealed class ComposeRunner(string executable, string dockerHost) : IComposeRunner
{
    public const string DefaultExecutable = "/usr/local/bin/docker-compose";

    private const int MaxOutput = 4 * 1024 * 1024;
    private static readonly TimeSpan Limit = TimeSpan.FromMinutes(10);

    /// <summary>The bundled binary, or null where there's none (a development run, an old image).</summary>
    public static ComposeRunner? FromEnvironment()
    {
        var executable = Environment.GetEnvironmentVariable("RIGGING_COMPOSE") is { Length: > 0 } set ? set : DefaultExecutable;
        var host = Environment.GetEnvironmentVariable("DOCKER_HOST") is { Length: > 0 } docker ? docker
            : OperatingSystem.IsWindows() ? "npipe:////./pipe/docker_engine" : "unix:///var/run/docker.sock";
        return File.Exists(executable) ? new ComposeRunner(executable, host) : null;
    }

    public async Task<ComposeResult> RunAsync(IReadOnlyList<string> arguments, string? input, bool envFiles, CancellationToken ct)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = OperatingSystem.IsWindows() ? Path.GetTempPath() : "/",
        };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        start.Environment.Clear();
        // Windows needs this one to start a process that opens pipes.
        if (OperatingSystem.IsWindows() && Environment.GetEnvironmentVariable("SystemRoot") is { } systemRoot)
        {
            start.Environment["SystemRoot"] = systemRoot;
        }

        start.Environment["DOCKER_HOST"] = dockerHost;
        start.Environment["HOME"] = "/nonexistent";
        start.Environment["DOCKER_CONFIG"] = "/nonexistent";
        start.Environment["COMPOSE_MENU"] = "false";
        start.Environment["COMPOSE_ANSI"] = "never";
        // Set here so a project's .env can't: Compose must never delete containers it wasn't asked about.
        start.Environment["COMPOSE_REMOVE_ORPHANS"] = "false";
        start.Environment["COMPOSE_IGNORE_ORPHANS"] = "true";
        if (!envFiles)
        {
            start.Environment["COMPOSE_DISABLE_ENV_FILE"] = "1";
        }

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(Limit);
        try
        {
            using var process = Process.Start(start) ?? throw new Win32Exception("It didn't start.");
            try
            {
                var output = ReadAsync(process.StandardOutput, limit.Token);
                var errors = ReadAsync(process.StandardError, limit.Token);
                if (input is not null)
                {
                    await process.StandardInput.BaseStream.WriteAsync(Encoding.UTF8.GetBytes(input), limit.Token);
                }

                // Closed, so anything Compose asks gets no answer, and it does nothing it would have asked about.
                process.StandardInput.Close();
                var (text, problems) = (await output, await errors);
                await process.WaitForExitAsync(limit.Token);
                // A warning lost in too much output would read as none, such as a variable that isn't set.
                return new ComposeResult(process.ExitCode == 0 && text is not null && problems is not null, text ?? "", problems ?? "");
            }
            finally
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
        }
        catch (Exception e) when (e is Win32Exception or IOException or InvalidOperationException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return new ComposeResult(false, "", "Compose couldn't be run, or took too long.");
        }
    }

    // All of a stream, or null when it's more than anything Compose has to say.
    private static async Task<string?> ReadAsync(StreamReader reader, CancellationToken ct)
    {
        var text = new StringBuilder();
        var chunk = new char[32 * 1024];
        var over = false;
        int read;
        while ((read = await reader.ReadAsync(chunk, ct)) > 0)
        {
            if (!over && text.Length + read <= MaxOutput)
            {
                text.Append(chunk, 0, read);
            }
            else
            {
                over = true;
            }
        }

        return over ? null : text.ToString();
    }
}
