using System.Globalization;
using System.Text;
using System.Text.Json;
using Rigging.Agent.Certificates;
using Rigging.Contracts;

namespace Rigging.Agent;

/// <summary>The read-only CLI commands: <c>inventory [--json]</c>, <c>facts</c> and <c>cert &lt;host&gt; [port]</c>.</summary>
internal static class ReadCommands
{
    public static async Task<int> InventoryAsync(IAgentOperations operations, bool json, TextWriter output, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(operations);
        ArgumentNullException.ThrowIfNull(output);
        var snapshot = await operations.InventoryListAsync(ct);
        if (json)
        {
            await output.WriteLineAsync(JsonSerializer.Serialize(snapshot, RiggingJson.Options).AsMemory(), ct);
            return 0;
        }

        var rows = snapshot.Containers.Select(c => new[]
        {
            c.Name,
            c.State.ToString().ToLowerInvariant(),
            c.Health == HealthState.None ? "-" : c.Health.ToString().ToLowerInvariant(),
            c.Image.Reference,
            c.Compose is null ? "-" : $"{c.Compose.Project}/{c.Compose.Service}",
            c.Ports.Count > 0 ? string.Join(", ", c.Ports.Select(FormatPort)) : c.Inspected ? "-" : "unknown (not inspected)",
            c.Inspected ? Risks(c.Risk) : "unknown (not inspected)",
        }).ToList();
        WriteTable(output, ["NAME", "STATE", "HEALTH", "IMAGE", "COMPOSE", "PORTS", "RISK"], rows);
        return 0;
    }

    public static async Task<int> FactsAsync(IAgentOperations operations, TextWriter output, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(operations);
        ArgumentNullException.ThrowIfNull(output);
        var facts = await operations.HostFactsAsync(ct);
        WriteTable(output, ["FACT", "VALUE"],
        [
            ["agent", facts.AgentVersion],
            ["os", facts.OperatingSystem],
            ["arch", facts.Architecture],
            ["docker", facts.DockerVersion],
            ["compose", facts.ComposeVersion ?? "unknown"],
            ["disk free", facts.DiskFreeBytes is { } free ? FormatBytes(free) : "unknown"],
            ["memory", facts.Health is { MemoryAvailableBytes: { } available, MemoryTotalBytes: { } total }
                ? $"{FormatBytes(available)} free of {FormatBytes(total)}" : "unknown"],
            .. (facts.Health?.Disks ?? []).Select(d => (string[])[$"disk {d.HostPath ?? d.Path}",
                $"{FormatBytes(d.FreeBytes)} free of {FormatBytes(d.TotalBytes)}"]),
        ]);
        return 0;
    }

    /// <summary>Probes a certificate directly; it needs no Docker, so a Docker problem can't get in its way.</summary>
    public static async Task<int> CertAsync(string host, string? portText, TextWriter output, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(output);
        var port = 443;
        if ((portText is not null && !int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out port))
            || !CertificateProbe.IsValidTarget(host, port))
        {
            await Console.Error.WriteLineAsync("rigging-agent: cert needs a DNS name or IP address, and a port from 1 to 65535.".AsMemory(), ct);
            return 2;
        }

        var status = await CertificateProbe.ProbeAsync(host, port, ct);
        WriteTable(output, ["FIELD", "VALUE"],
        [
            ["address", $"{status.Host}:{status.Port}"],
            ["reachable", status.Reachable ? "yes" : "no"],
            ["issuer", status.Issuer ?? "-"],
            ["names", status.Names.Count == 0 ? "-" : string.Join(", ", status.Names)],
            ["expires", status.NotAfter?.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture) ?? "-"],
            ["chain valid", status.ChainValid ? "yes" : "no"],
            ["problem", status.Problem ?? "-"],
        ]);
        return status.Reachable && status.ChainValid ? 0 : 1;
    }

    private static string FormatPort(PortBinding p) =>
        string.Create(CultureInfo.InvariantCulture, $"{(p.HostIp.Contains(':', StringComparison.Ordinal) ? $"[{p.HostIp}]" : p.HostIp)}:{p.HostPort}->{p.ContainerPort}/{p.Protocol}");

    private static string Risks(RiskFlags risk)
    {
        var flags = new List<string>();
        if (risk.Privileged) flags.Add("privileged");
        if (risk.HostNetwork) flags.Add("host-network");
        if (risk.HostPid) flags.Add("host-pid");
        if (risk.DockerSocketMounted) flags.Add("docker-socket");
        if (risk.Devices) flags.Add("devices");
        flags.AddRange(risk.CapAdd.Select(c => $"cap:{c}"));
        flags.AddRange(risk.Loosened().Select(l => l.Replace(' ', '-')));
        return flags.Count == 0 ? "-" : string.Join(",", flags);
    }

    private static string FormatBytes(long bytes) =>
        string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024 * 1024):0.0} GiB");

    // Container names and labels are untrusted, so control and format characters (terminal escapes, bidi overrides)
    // are shown as '?' instead of reaching the terminal.
    internal static string TerminalSafe(string text)
    {
        var builder = new StringBuilder(text.Length);
        foreach (var rune in text.EnumerateRunes())
        {
            var category = Rune.GetUnicodeCategory(rune);
            builder.Append(category is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.LineSeparator
                or UnicodeCategory.ParagraphSeparator or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned
                || rune == Rune.ReplacementChar ? "?" : rune.ToString());
        }

        return builder.ToString();
    }

    private static void WriteTable(TextWriter output, string[] header, IReadOnlyList<string[]> rows)
    {
        var safe = rows.Select(r => r.Select(TerminalSafe).ToArray()).ToList();
        var widths = header.Select((h, i) => Math.Max(h.Length, safe.Count == 0 ? 0 : safe.Max(r => r[i].Length))).ToArray();
        output.WriteLine(Line(header));
        foreach (var row in safe)
            output.WriteLine(Line(row));

        string Line(string[] cells) => string.Join("  ", cells.Select((c, i) => i == cells.Length - 1 ? c : c.PadRight(widths[i]))).TrimEnd();
    }
}
