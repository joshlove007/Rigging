using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Auth.Profiles;

/// <summary>What a provider said about the person who just signed in. <see cref="Photo"/> fetches their picture.</summary>
internal sealed record ProviderProfile(string? DisplayName, string? Email, Func<CancellationToken, Task<byte[]?>>? Photo);

/// <summary>
/// Copies the display name, email and picture from where someone signs in (adapted from HomePort's AvatarSync). A name
/// or picture the person chose themselves is never overwritten. Best effort: a sign-in never fails over it.
/// </summary>
internal sealed partial class ProfileSync(IServiceScopeFactory scopes, AvatarFiles files, ILogger<ProfileSync> logger)
{
    public const int MaxName = 128;
    public const int MaxEmail = 254;

    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(10);

    public async Task ApplyAsync(string provider, string issuer, string subject, ProviderProfile profile, CancellationToken cancellationToken)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var link = await db.AdminLinks.AsNoTracking()
                .FirstOrDefaultAsync(l => l.Provider == provider && l.Issuer == issuer && l.Subject == subject, cancellationToken);
            if (link is null)
            {
                return;
            }

            var id = link.AdminId;
            if (Clean(profile.DisplayName, MaxName) is { } name)
            {
                await db.Admins.Where(a => a.Id == id && !a.DisplayNameChosen)
                    .ExecuteUpdateAsync(s => s.SetProperty(a => a.DisplayName, name), cancellationToken);
            }

            if (Clean(profile.Email, MaxEmail) is { } email)
            {
                await db.Admins.Where(a => a.Id == id).ExecuteUpdateAsync(s => s.SetProperty(a => a.Email, email), cancellationToken);
            }

            // An upload is never replaced, so there's nothing to fetch for it.
            if (profile.Photo is null ||
                AvatarFiles.IsUpload(await db.Admins.AsNoTracking().Where(a => a.Id == id).Select(a => a.Picture).FirstOrDefaultAsync(cancellationToken)))
            {
                return;
            }

            byte[]? photo;
            using (var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                budget.CancelAfter(Budget);
                photo = await profile.Photo(budget.Token);
            }

            var current = await db.Admins.AsNoTracking().Where(a => a.Id == id).Select(a => a.Picture).FirstOrDefaultAsync(cancellationToken);
            if (photo is null || AvatarFiles.Sniff(photo) is null || AvatarFiles.IsUpload(current) || (current is not null && files.Holds(current, photo)))
            {
                return;
            }

            if (await files.SaveAsync(photo, upload: false, cancellationToken) is not { } saved)
            {
                return;
            }

            // Only over the picture just read, so an upload finishing meanwhile isn't undone.
            var changed = await db.Admins.Where(a => a.Id == id && a.Picture == current)
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.Picture, saved), cancellationToken);
            files.Delete(changed == 1 ? current : saved);
        }
        catch (Exception e) when (e is DbUpdateException or Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException or HttpRequestException or OperationCanceledException)
        {
            LogFailed(logger, provider, e);
        }
    }

    /// <summary>A name or address as stored: no control characters, trimmed, cut to length; null when nothing is left.</summary>
    public static string? Clean(string? value, int max)
    {
        var text = new string([.. (value ?? string.Empty).Where(c => !char.IsControl(c))]).Trim();
        return text.Length == 0 ? null : text.Length > max ? text[..max].TrimEnd() : text;
    }

    [LoggerMessage(LogLevel.Warning, "The profile from sign-in provider {Provider} couldn't be saved")]
    private static partial void LogFailed(ILogger logger, string provider, Exception exception);
}
