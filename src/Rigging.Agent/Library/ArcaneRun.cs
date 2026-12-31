using System.Globalization;
using System.Text.Json;

namespace Rigging.Agent.Library;

/// <summary>A volume or bind mount a project backup holds. <see cref="Name"/> is the volume, or the bind's host path.</summary>
internal sealed record ArcaneProjectVolume(string Key, string Name, string Kind, bool Included, bool Missing = false);

/// <summary>One volume or project backup as Arcane records it.</summary>
/// <param name="Status"><c>running</c>, <c>succeeded</c> or <c>failed</c>.</param>
/// <param name="Destination"><c>local</c>, <c>s3</c> or <c>local_s3</c>; <c>s3</c> is any remote storage.</param>
internal sealed record ArcaneRun(
    string Id, DateTimeOffset CreatedAt, string Status, string Destination, string? S3DestinationId, bool HasRemoteSnapshot,
    bool Files, IReadOnlyList<ArcaneProjectVolume> Volumes, string? Error = null)
{
    public bool Running => Status == "running";

    /// <summary>
    /// Arcane calls a run succeeded when the copy on this host worked and the one off it didn't, and says so in
    /// <see cref="Error"/>. That isn't a backup to count.
    /// </summary>
    public bool CopyFailed => Status == "succeeded" && Error is { Length: > 0 };

    public bool Failed => Status == "failed" || CopyFailed;

    public bool Remote => Destination != "local" && HasRemoteSnapshot;

    /// <summary>It worked and can still be read from somewhere.</summary>
    public bool Usable => Status == "succeeded" && !CopyFailed && (Destination != "s3" || Remote);

    /// <summary>The remote storage to copy to again, when this one has a copy off the host.</summary>
    public string? RemoteDestination => Remote && S3DestinationId is { Length: > 0 } id ? id : null;

    private const string Nonsense = "Arcane's answer made no sense. Check its address.";

    public static IReadOnlyList<ArcaneRun> ReadList(string body) => Read(body, data =>
        data.ValueKind == JsonValueKind.Null ? [] : data.EnumerateArray().Select(Parse).ToList());

    public static ArcaneRun ReadOne(string body) => Read(body, Parse);

    public static IReadOnlyList<ArcaneProjectVolume> ReadOptions(string body) => Read(body, data => ReadVolumes(data, "volumes"));

    private static T Read<T>(string body, Func<JsonElement, T> read)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            return read(document.RootElement.GetProperty("data"));
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or FormatException
            or ArgumentException)
        {
            throw new ArcaneException(Nonsense);
        }
    }

    private static ArcaneRun Parse(JsonElement item) => new(
        item.GetProperty("id").GetString() is { Length: > 0 } id ? id : throw new FormatException(),
        // The volume list says it as a time, the answer to starting one as a string.
        DateTimeOffset.Parse(item.GetProperty("createdAt").GetString()!, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal),
        Text(item, "status") ?? "running",
        Text(item, "destination") ?? "local",
        Text(item, "s3DestinationId"),
        Text(item, "remoteSnapshotId") is { Length: > 0 }
            && !(item.TryGetProperty("remoteAvailable", out var there) && there.ValueKind == JsonValueKind.False),
        item.TryGetProperty("files", out var files) && files.ValueKind == JsonValueKind.True,
        ReadVolumes(item, "volumes"),
        Text(item, "error"));

    private static List<ArcaneProjectVolume> ReadVolumes(JsonElement item, string name) =>
        item.TryGetProperty(name, out var list) && list.ValueKind == JsonValueKind.Array
            ? [.. list.EnumerateArray().Select(v => new ArcaneProjectVolume(
                Text(v, "key") ?? "", Text(v, "name") ?? "", Text(v, "kind") ?? "named", Flag(v, "included"), Flag(v, "missing")))]
            : [];

    private static string? Text(JsonElement item, string name) =>
        item.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static bool Flag(JsonElement item, string name) =>
        item.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;
}
