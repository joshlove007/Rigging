namespace Rigging.Web.Status;

/// <summary>
/// Where the API and the MCP tools get app statuses: <see cref="StatusService"/>, the same report the Apps page shows.
/// Tests put a fixed report in its place.
/// </summary>
public interface IAppStatusSource
{
    Task<StatusReport> GetAsync(CancellationToken ct);
}
