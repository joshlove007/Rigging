using System.Globalization;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;

namespace Rigging.Web.Components.Parts;

/// <summary>Small helpers shared by the pages.</summary>
public static class Format
{
    public static string Ago(DateTimeOffset at, DateTimeOffset now)
    {
        var age = now - at;
        return age < TimeSpan.FromSeconds(90) ? "just now"
            : age < TimeSpan.FromMinutes(90) ? $"{(int)Math.Round(age.TotalMinutes)} minutes ago"
            : age < TimeSpan.FromHours(36) ? $"{(int)Math.Round(age.TotalHours)} hours ago"
            : at.UtcDateTime.ToString("d MMM yyyy", CultureInfo.InvariantCulture);
    }

    public static string Bytes(long? bytes) => bytes switch
    {
        null => "unknown",
        >= 1L << 40 => (bytes.Value / (double)(1L << 40)).ToString("0.0 'TB'", CultureInfo.InvariantCulture),
        >= 1L << 30 => (bytes.Value / (double)(1L << 30)).ToString("0 'GB'", CultureInfo.InvariantCulture),
        _ => (bytes.Value / (double)(1L << 20)).ToString("0 'MB'", CultureInfo.InvariantCulture),
    };

    public static string Count(int n, string one, string? many = null) => n == 1 ? $"1 {one}" : $"{n} {many ?? one + "s"}";

    /// <summary>What each connected host says about itself; hosts that don't answer are left out.</summary>
    public static async Task<IReadOnlyDictionary<string, HostFacts>> HostFactsAsync(
        AgentConnections agents, IEnumerable<string> hostIds, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(agents);
        var facts = await Task.WhenAll(hostIds.Where(agents.IsConnected).Select(async id =>
        {
            try
            {
                return (Id: id, Facts: await agents.CallAsync<HostFacts?>(id, AgentOps.HostFacts, null, ct));
            }
            catch (AgentCallException)
            {
                return (Id: id, Facts: null);
            }
        }));
        return facts.Where(f => f.Facts is not null).ToDictionary(f => f.Id, f => f.Facts!, StringComparer.Ordinal);
    }
}
