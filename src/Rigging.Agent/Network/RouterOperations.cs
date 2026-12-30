using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Network;

/// <summary>
/// The router ops. Rigging remembers, on the agent, a hash of each port forward it made; changing or deleting any other
/// one (or one changed elsewhere since) needs the admin's confirmation, and every change quotes the revision it was
/// made against.
/// </summary>
/// <param name="connections">The router connections set up on this agent.</param>
/// <param name="open">A provider for one of them, or why it can't be used.</param>
internal sealed class RouterOperations(
    Func<IReadOnlyList<RouterConnectionRef>> connections,
    Func<string, (IRouterProvider? Router, string? Problem)> open,
    string stateDirectory) : IDisposable
{
    public const string NotSetUp = "No router is connected on this host.";

    private const string Changed = "That port forward changed since the page was read. Reload and try again.";

    private static readonly TimeSpan WriteLimit = TimeSpan.FromSeconds(30);

    private readonly string _folder = Path.Combine(stateDirectory, "network");
    private readonly SemaphoreSlim _writing = new(1, 1);

    private string MarksFile => Path.Combine(_folder, "forwards.json");

    public void Dispose() => _writing.Dispose();

    /// <summary>A hash of exactly what a forward says.</summary>
    internal static string Revision(PortForwardSpec forward) =>
        Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(forward, RiggingJson.Options)))[..32];

    public async Task<RouterOverview> OverviewAsync(RouterArgs args, CancellationToken ct)
    {
        var (connection, all) = Find(args.ConnectionId);
        RouterOverview Failed(string? problem) => new(connection, all, null, [], [], [], problem);
        if (args.ListOnly)
        {
            return Failed(null);
        }

        if (connection is null)
        {
            return Failed(all.Count == 0 ? NotSetUp : "That router connection is gone.");
        }

        var (router, problem) = open(connection.Id);
        if (router is null)
        {
            return Failed(problem);
        }

        using (router)
        {
            try
            {
                var forwards = await router.ForwardsAsync(ct);
                var info = await router.InfoAsync(ct);
                var devices = await router.DevicesAsync(ct);
                var clients = await router.ClientsAsync(ct);
                var marks = ReadMarks();
                return new(connection, all, info, devices, clients,
                    [.. forwards.Select(f => new PortForwardInfo(f.Id, f.Forward, Owner(marks, f), Revision(f.Forward)))]);
            }
            catch (RouterException e)
            {
                return Failed(e.Message);
            }
        }
    }

    public Task<ForwardChange> SaveAsync(ForwardSaveArgs args, CancellationToken ct)
    {
        var spec = args.Forward with
        {
            Name = args.Forward.Name?.Trim() ?? "",
            ExternalPort = args.Forward.ExternalPort?.Replace(" ", "", StringComparison.Ordinal) ?? "",
            ForwardIp = args.Forward.ForwardIp?.Trim() ?? "",
            ForwardPort = args.Forward.ForwardPort?.Replace(" ", "", StringComparison.Ordinal) ?? "",
            Source = string.IsNullOrWhiteSpace(args.Forward.Source) ? "any" : args.Forward.Source.Trim(),
        };
        return Problem(spec) is { } problem
            ? Task.FromResult(new ForwardChange(RouterStates.Refused, args.Id, problem))
            : ChangeAsync(args.ConnectionId, args.Id, (router, forwards, write) => args.Id is null
                ? CreateAsync(router, forwards, spec, write)
                : UpdateAsync(router, forwards, args, spec, write), ct);
    }

    public Task<ForwardChange> DeleteAsync(ForwardDeleteArgs args, CancellationToken ct) =>
        ChangeAsync(args.ConnectionId, args.Id, async (router, forwards, write) =>
        {
            if (forwards.FirstOrDefault(f => f.Id == args.Id) is not { } current)
            {
                Remember(args.Id, null);
                return new(RouterStates.Unchanged, args.Id, "Already gone.");
            }

            if (Refusal(current, args.Revision, args.ConfirmNotRiggings) is { } refusal)
            {
                return refusal;
            }

            using var limit = write();
            await router.DeleteForwardAsync(args.Id, limit.Token);
            Remember(args.Id, null);
            return new(RouterStates.Applied, args.Id, $"Deleted \"{current.Forward.Name}\".");
        }, ct);

    private async Task<ForwardChange> CreateAsync(
        IRouterProvider router, IReadOnlyList<RouterForward> forwards, PortForwardSpec spec, Func<CancellationTokenSource> write)
    {
        if (forwards.FirstOrDefault(f => f.Forward == spec) is { } same)
        {
            return new(RouterStates.Unchanged, same.Id, "That port forward is already there.");
        }

        if (Conflict(forwards, spec, null) is { } conflict)
        {
            return new(RouterStates.Refused, null, conflict);
        }

        using var limit = write();
        var created = await router.CreateForwardAsync(spec, limit.Token);
        var message = Remember(created.Id, Revision(created.Forward))
            ? $"Added \"{spec.Name}\"."
            : $"Added \"{spec.Name}\", but the agent couldn't record it as Rigging's, so changing it will ask you to confirm.";
        return new(RouterStates.Applied, created.Id, message);
    }

    private async Task<ForwardChange> UpdateAsync(
        IRouterProvider router, IReadOnlyList<RouterForward> forwards, ForwardSaveArgs args, PortForwardSpec spec,
        Func<CancellationTokenSource> write)
    {
        if (forwards.FirstOrDefault(f => f.Id == args.Id) is not { } current)
        {
            return new(RouterStates.Refused, args.Id, "That port forward is gone. Reload.");
        }

        if (Refusal(current, args.Revision, args.ConfirmNotRiggings) is { } refusal)
        {
            return refusal;
        }

        var was = current.Forward;
        if (was == spec)
        {
            return new(RouterStates.Unchanged, current.Id, "Already set that way.");
        }

        if ((spec.ExternalPort != was.ExternalPort || spec.Protocol != was.Protocol || spec.Enabled != was.Enabled
                || spec.Source != was.Source)
            && Conflict(forwards, spec, current.Id) is { } conflict)
        {
            return new(RouterStates.Refused, current.Id, conflict);
        }

        var owner = Owner(ReadMarks(), current);
        using var limit = write();
        var updated = await router.UpdateForwardAsync(current.Id, spec, limit.Token);
        // Editing someone else's forward doesn't make it Rigging's.
        if (owner != ForwardOwner.Other)
        {
            Remember(current.Id, Revision(updated.Forward));
        }

        return new(RouterStates.Applied, current.Id, $"Changed \"{spec.Name}\".");
    }

    private async Task<ForwardChange> ChangeAsync(
        string? connectionId, string? id,
        Func<IRouterProvider, IReadOnlyList<RouterForward>, Func<CancellationTokenSource>, Task<ForwardChange>> change,
        CancellationToken ct)
    {
        ForwardChange Refused(string message) => new(RouterStates.Refused, id, message);
        var (connection, all) = Find(connectionId);
        if (connection is null)
        {
            return Refused(all.Count == 0 ? NotSetUp : "That router connection is gone.");
        }

        var (router, problem) = open(connection.Id);
        if (router is null)
        {
            return Refused(problem ?? NotSetUp);
        }

        using (router)
        {
            var writing = false;
            await _writing.WaitAsync(ct);
            try
            {
                var forwards = await router.ForwardsAsync(ct);
                // Once writing starts it finishes, even if the request is cancelled or the connection drops.
                return await change(router, forwards, () =>
                {
                    writing = true;
                    return new CancellationTokenSource(WriteLimit);
                });
            }
            catch (RouterException e)
            {
                return writing && e.Lost ? new(RouterStates.Unknown, id, e.Message) : Refused(e.Message);
            }
            catch (OperationCanceledException) when (writing)
            {
                return new(RouterStates.Unknown, id, "The router took too long, so the change may or may not have been made.");
            }
            finally
            {
                _writing.Release();
            }
        }
    }

    private ForwardChange? Refusal(RouterForward current, string? revision, bool confirmed)
    {
        if (revision != Revision(current.Forward))
        {
            return new(RouterStates.Refused, current.Id, Changed);
        }

        return Owner(ReadMarks(), current) != ForwardOwner.Rigging && !confirmed
            ? new(RouterStates.Refused, current.Id,
                $"Rigging didn't make \"{current.Forward.Name}\" (or it was changed since), so changing it needs your confirmation.")
            : null;
    }

    private static string? Conflict(IReadOnlyList<RouterForward> forwards, PortForwardSpec spec, string? self)
    {
        if (!spec.Enabled)
        {
            return null;
        }

        var other = forwards.FirstOrDefault(f => f.Id != self && f.Forward.Enabled
            && PortList.SameProtocol(f.Forward.Protocol, spec.Protocol)
            && PortList.Overlap(f.Forward.ExternalPort, spec.ExternalPort)
            && (f.Forward.Source == "any" || spec.Source == "any" || f.Forward.Source == spec.Source));
        return other is null
            ? null
            : $"Port {spec.ExternalPort} is already forwarded by \"{other.Forward.Name}\". Change that one instead.";
    }

    internal static string? Problem(PortForwardSpec spec)
    {
        if (spec.Name.Length is 0 or > 64 || spec.Name.Any(char.IsControl))
        {
            return "Give it a name of up to 64 characters.";
        }

        if (PortList.Parse(spec.ExternalPort) is null || PortList.Parse(spec.ForwardPort) is null)
        {
            return "Ports are numbers from 1 to 65535, ranges like 8000-8010, or a comma list.";
        }

        if (!IsIpv4(spec.ForwardIp, out var ip) || IPAddress.IsLoopback(ip) || ip.GetAddressBytes()[0] is 0 or >= 224)
        {
            return "Forward to an IPv4 address on your network, such as 192.168.1.10.";
        }

        if (spec.Protocol is not ("tcp" or "udp" or "tcp_udp"))
        {
            return "The protocol is TCP, UDP or both.";
        }

        var source = spec.Source.Split('/');
        var validSource = spec.Source == "any"
            || (IsIpv4(source[0], out _) && (source.Length == 1
                || (source.Length == 2 && int.TryParse(source[1], NumberStyles.None, CultureInfo.InvariantCulture, out var bits) && bits <= 32)));
        return validSource ? null : "The allowed source is \"any\", an IPv4 address or a subnet such as 203.0.113.0/24.";
    }

    // Only the dotted form: IPAddress also reads "10" or "0x7f.1" as addresses.
    private static bool IsIpv4(string text, out IPAddress ip) =>
        IPAddress.TryParse(text, out ip!) && ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() == text;

    private (RouterConnectionRef? Connection, IReadOnlyList<RouterConnectionRef> All) Find(string? id)
    {
        var all = connections();
        return (id is null ? (all.Count > 0 ? all[0] : null) : all.FirstOrDefault(c => c.Id == id), all);
    }

    private static ForwardOwner Owner(Dictionary<string, string> marks, RouterForward forward) =>
        !marks.TryGetValue(forward.Id, out var mark) ? ForwardOwner.Other
        : mark == Revision(forward.Forward) ? ForwardOwner.Rigging
        : ForwardOwner.RiggingChangedElsewhere;

    private Dictionary<string, string> ReadMarks()
    {
        try
        {
            return File.Exists(MarksFile)
                ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(MarksFile), RiggingJson.Options) ?? []
                : [];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            // Nothing is Rigging's then, which only means asking first.
            return [];
        }
    }

    /// <summary>Records (or with null forgets) a forward Rigging made; false when it couldn't be written.</summary>
    private bool Remember(string id, string? mark)
    {
        var marks = ReadMarks();
        if (mark is null)
        {
            if (!marks.Remove(id))
            {
                return true;
            }
        }
        else
        {
            marks[id] = mark;
        }

        try
        {
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(_folder);
            }
            else
            {
                Directory.CreateDirectory(_folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            KeyFiles.WriteOwnerOnly(MarksFile, JsonSerializer.Serialize(marks, RiggingJson.Options));
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
