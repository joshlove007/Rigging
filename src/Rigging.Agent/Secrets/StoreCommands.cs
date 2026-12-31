using System.Globalization;
using System.Text;
using Rigging.Agent.Channel;
using Rigging.Contracts;

namespace Rigging.Agent.Secrets;

/// <summary><c>store status</c> and <c>store restore</c>: the secret store on the host, without any value.</summary>
internal static class StoreCommands
{
    public const string Usage = "Usage: rigging-agent store status|restore [--state <folder>]";

    /// <summary>The store for a state folder, with its machine key in <c>secret-store.key</c> there.</summary>
    public static SecretStore For(string stateDirectory) => new(stateDirectory, TimeProvider.System);

    public static int Run(string[] args, TextReader input, TextWriter output, TextWriter error)
    {
        var state = AgentState.Resolve(Option(args, "--state"));
        switch (args)
        {
            case ["status", ..]:
                Status(For(state.Directory), output);
                return 0;
            case ["restore", ..]:
                if ((state.Tighten() ?? state.CheckEntries()) is { } problem)
                {
                    error.WriteLine(problem);
                    return 1;
                }

                var store = For(state.Directory);
                if (store.Info().State == SecretStoreStates.Open)
                {
                    output.WriteLine("The secret store already opens with its key file. Nothing to restore.");
                    return 0;
                }

                error.Write("Recovery key: ");
                var typed = Console.IsInputRedirected || !ReferenceEquals(input, Console.In) ? input.ReadLine() : ReadHidden(error);
                try
                {
                    output.WriteLine(store.Restore(typed ?? ""));
                    return 0;
                }
                catch (AgentRefusal e)
                {
                    error.WriteLine(e.Message);
                    return 1;
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    error.WriteLine($"The agent couldn't write its state folder ({e.Message}). Give it to the agent's user (uid 1654), then try again.");
                    return 1;
                }

            default:
                error.WriteLine(Usage);
                return 2;
        }
    }

    private static void Status(SecretStore store, TextWriter output)
    {
        var info = store.Info();
        output.WriteLine(info.State switch
        {
            SecretStoreStates.None => "No secret store yet: the agent makes it with the first secret it saves.",
            SecretStoreStates.Open => $"The secret store is open: {info.Items.Count} secret(s).",
            SecretStoreStates.Locked => $"The secret store is locked: its key file ({store.KeyPath}) is missing or doesn't fit. Unlock it on the host's page in Rigging, or run rigging-agent store restore, with the recovery key.",
            _ => "The secret store was changed or damaged, so it can't be opened. Restore the state folder from a backup.",
        });
        foreach (var item in info.Items)
        {
            var used = string.Join(", ", item.UsedBy.Select(u => u.Name));
            var expires = item.ExpiresAt is { } at ? $", expires {at.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}" : "";
            output.WriteLine(ReadCommands.TerminalSafe($"  {item.Name} ({item.Kind}{expires}){(used.Length > 0 ? " used by " + used : "")}"));
        }

        if (info.RecoveryKeyPending)
        {
            output.WriteLine("Its recovery key hasn't been saved yet: open this host in Rigging to see it, once.");
        }
    }

    // The key isn't echoed, so it doesn't stay on the screen or in a terminal's scrollback.
    private static string ReadHidden(TextWriter prompt)
    {
        var typed = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                break;
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                typed.Length = Math.Max(0, typed.Length - 1);
            }
            else if (!char.IsControl(key.KeyChar))
            {
                typed.Append(key.KeyChar);
            }
        }

        prompt.WriteLine();
        return typed.ToString();
    }

    private static string? Option(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
    }
}
