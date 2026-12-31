using System.Collections.Concurrent;

namespace Rigging.Web.Library;

/// <summary>The choices on the SHIP Directory page that aren't in its link.</summary>
internal sealed record DirectoryDraft(string HostId, bool Plain, int Ldap, int Ldaps);

/// <summary>
/// Keeps them, on the server and for one return, while an admin signs in again at their provider to confirm it's them.
/// Kept out of the address so a link can't set them, such as publishing plain LDAP.
/// </summary>
internal sealed class DirectoryDrafts(TimeProvider time)
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private readonly ConcurrentDictionary<string, (DirectoryDraft Draft, DateTimeOffset At)> _drafts = new(StringComparer.Ordinal);

    public void Save(string? sessionId, DirectoryDraft draft)
    {
        foreach (var (id, kept) in _drafts)
        {
            if (time.GetUtcNow() - kept.At >= Lifetime)
            {
                _drafts.TryRemove(id, out _);
            }
        }

        if (sessionId is not null)
        {
            _drafts[sessionId] = (draft, time.GetUtcNow());
        }
    }

    public DirectoryDraft? Take(string? sessionId) =>
        sessionId is not null && _drafts.TryRemove(sessionId, out var kept) && time.GetUtcNow() - kept.At < Lifetime ? kept.Draft : null;
}
