using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>One install waiting for, or past, the host's approval.</summary>
internal sealed record LibraryPlan(
    string Code, string Project, string Compose, string ComposeSha256, DateTimeOffset CreatedAt,
    string State, DateTimeOffset UpdatedAt, string? Message = null);

/// <summary>
/// The plans, one owner-only file each in <c>plans/</c> of the state folder, shared by <c>run</c> (which makes them) and
/// <c>plans approve</c> (which deploys them).
/// </summary>
internal sealed partial class LibraryPlans(string stateDirectory, TimeProvider time)
{
    public static readonly TimeSpan ApprovalWindow = TimeSpan.FromMinutes(30);

    /// <summary>The longest a deploy may take; one still "deploying" well after this was interrupted.</summary>
    internal static readonly TimeSpan DeployLimit = TimeSpan.FromMinutes(15);

    private const int MaxPending = 5;
    private const string CodeAlphabet = "23456789ACDEFGHJKLMNPQRSTUVWXYZ";

    private readonly string _folder = Path.Combine(stateDirectory, "plans");
    private readonly Lock _lock = new();

    public DateTimeOffset Now => time.GetUtcNow();

    /// <summary>The plan with this code, or null. A plan left waiting or deploying too long reads as such.</summary>
    public LibraryPlan? Read(string code)
    {
        if (!Code().IsMatch(code))
        {
            return null;
        }

        try
        {
            var plan = JsonSerializer.Deserialize<LibraryPlan>(File.ReadAllText(PathOf(code)), RiggingJson.Options);
            return plan?.State switch
            {
                LibraryStates.Pending when Now - plan.CreatedAt > ApprovalWindow => plan with { State = LibraryStates.Expired },
                LibraryStates.Deploying when Now - plan.UpdatedAt > DeployLimit + TimeSpan.FromMinutes(1) =>
                    plan with { State = LibraryStates.Failed, Message = "The deploy was interrupted. Check the project in Arcane." },
                _ => plan,
            };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// The waiting plan for this exact project and compose text, making one if there's none. Only the newest few wait at
    /// once, and day-old plans are deleted.
    /// </summary>
    public LibraryPlan Request(string project, string compose, string composeSha256)
    {
        lock (_lock)
        {
            CreateFolder();
            var pending = new List<LibraryPlan>();
            foreach (var path in Directory.GetFiles(_folder, "rp_*.json"))
            {
                var plan = Read(Path.GetFileNameWithoutExtension(path));
                if (plan is null || Now - plan.UpdatedAt > TimeSpan.FromDays(1))
                {
                    File.Delete(path);
                    File.Delete(Path.ChangeExtension(path, ".claim"));
                }
                else if (plan.State == LibraryStates.Pending)
                {
                    pending.Add(plan);
                }
            }

            if (pending.FirstOrDefault(p => p.Project == project && p.ComposeSha256 == composeSha256) is { } same)
            {
                return same;
            }

            foreach (var old in pending.OrderByDescending(p => p.CreatedAt).Skip(MaxPending - 1))
            {
                File.Delete(PathOf(old.Code));
            }

            string code;
            do
            {
                code = "rp_" + RandomNumberGenerator.GetString(CodeAlphabet, 6);
            }
            while (File.Exists(PathOf(code)));

            var made = new LibraryPlan(code, project, compose, composeSha256, Now, LibraryStates.Pending, Now);
            Save(made);
            return made;
        }
    }

    /// <summary>Takes a plan for deploying. Only one caller ever gets true for a code, so an approval is used once.</summary>
    public bool TryClaim(string code)
    {
        try
        {
            using var claim = new FileStream(Path.Combine(_folder, code + ".claim"), FileMode.CreateNew, FileAccess.Write);
            return true;
        }
        catch (IOException)
        {
            return false;
        }
    }

    public void Save(LibraryPlan plan)
    {
        CreateFolder();
        var temp = Path.Combine(_folder, $".{Guid.NewGuid():N}.tmp");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using (var stream = new FileStream(temp, options))
        {
            JsonSerializer.Serialize(stream, plan, RiggingJson.Options);
        }

        File.Move(temp, PathOf(plan.Code), overwrite: true);
    }

    private void CreateFolder()
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(_folder);
        }
        else
        {
            Directory.CreateDirectory(_folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    private string PathOf(string code) => Path.Combine(_folder, code + ".json");

    [GeneratedRegex(@"^rp_[0-9A-Z]{6}\z")]
    private static partial Regex Code();
}
