using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Rigging.Agent.Channel;

namespace Rigging.Agent.Stacks;

/// <summary>One line of the journal. Never holds a secret value: names, ids, states and fixed words only.</summary>
/// <param name="Kind">"start" and "end" of an approved plan, "step-start" and "step-end" of one Docker write,
/// "kept-volume" for an unnamed volume a remove leaves behind (its container, then path and name), or "refused".</param>
internal sealed record JournalLine(
    DateTimeOffset At,
    string Kind,
    string Plan,
    string Op,
    string Project,
    IReadOnlyList<string>? Containers = null,
    string? Result = null);

/// <summary>
/// <c>/state/journal/stacks.log</c>: what the agent did to containers, added to and never rewritten, one JSON line at
/// the start and end of each approved plan and of each Docker write (docs/design-host-control.md A.4).
/// </summary>
internal sealed class StackJournal(string stateDirectory)
{
    public const string FileName = "stacks.log";

    private const int MaxReadBytes = 1024 * 1024;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly Lock _gate = new();

    public string FilePath { get; } = Path.Combine(Path.GetFullPath(stateDirectory), "journal", FileName);

    /// <exception cref="IOException">It couldn't be written.</exception>
    public void Append(JournalLine line)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(line, Json) + "\n");
        lock (_gate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            if (OperatingSystem.IsLinux())
            {
                using var stream = UnixFiles.AppendNoFollow(FilePath);
                stream.Write(bytes);
                return;
            }

            var options = new FileStreamOptions { Mode = FileMode.Append, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using var file = new FileStream(FilePath, options);
            file.Write(bytes);
        }
    }

    /// <summary>The lines in the journal's last megabyte, oldest first; a broken line is skipped.</summary>
    public IReadOnlyList<JournalLine> Recent()
    {
        lock (_gate)
        {
            if (!File.Exists(FilePath))
            {
                return [];
            }

            using var stream = File.OpenRead(FilePath);
            stream.Seek(Math.Max(0, stream.Length - MaxReadBytes), SeekOrigin.Begin);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            var lines = new List<JournalLine>();
            while (reader.ReadLine() is { } text)
            {
                try
                {
                    if (JsonSerializer.Deserialize<JournalLine>(text, Json) is { Kind: not null } line)
                    {
                        lines.Add(line);
                    }
                }
                catch (JsonException)
                {
                    // A line cut by a stop mid-write, or by where the reading began.
                }
            }

            return lines;
        }
    }
}
