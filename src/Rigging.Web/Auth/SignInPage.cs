using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>How the sign-in page looks, set in Settings (HomePort's sign-in settings and background).</summary>
internal sealed record SignInPageSettings
{
    public const string LayoutClassic = "classic";
    public const string LayoutSsoFirst = "sso_first";
    public const string LayoutSsoOnly = "sso_only";
    public const int MinDim = 20;
    public const int MaxDim = 80;

    public string Layout { get; init; } = LayoutSsoFirst;
    public string? Title { get; init; }
    public string? Text { get; init; }
    public string? ResetUrl { get; init; }
    public string? ResetText { get; init; }
    public string? ForgotUsernameUrl { get; init; }
    public string? ForgotUsernameText { get; init; }
    public string? RegisterUrl { get; init; }
    public string? RegisterText { get; init; }
    public bool NewTab { get; init; } = true;

    /// <summary>The background photo's file name in <c>&lt;data&gt;/signin</c>, or null.</summary>
    public string? Background { get; init; }

    public int Dim { get; init; } = 45;

    /// <summary>Only http(s) links are ever shown.</summary>
    public static bool IsLink(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var link) && (link.Scheme == Uri.UriSchemeHttps || link.Scheme == Uri.UriSchemeHttp);
}

internal sealed partial class SignInPageStore(IServiceScopeFactory scopes, string dataPath, TimeProvider time) : IDisposable
{
    public const string Key = "signin.page";
    public const string BackgroundPath = "/signin/background/";

    public SignInPageSettings Current { get; private set; } = new();

    private string Folder => Path.GetFullPath(Path.Combine(dataPath, "signin"));

    public async Task LoadAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if ((await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == Key, ct))?.Value is { } value)
        {
            Current = JsonSerializer.Deserialize<SignInPageSettings>(value)!;
        }
    }

    private readonly SemaphoreSlim _saving = new(1, 1);

    public void Dispose() => _saving.Dispose();

    /// <summary>
    /// Saves the options; <paramref name="upload"/> replaces the background photo, <paramref name="removeBackground"/>
    /// drops it. Returns why nothing was saved, or null.
    /// </summary>
    public async Task<string?> SaveAsync(
        SignInPageSettings draft, byte[]? upload, bool removeBackground, string actor, string? address, CancellationToken ct = default)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        // One save at a time, so the photo a save keeps can't be the one another just deleted.
        await _saving.WaitAsync(ct);
        try
        {
            return await SaveOneAsync(draft, upload, removeBackground, actor, address, ct);
        }
        finally
        {
            _saving.Release();
        }
    }

    private async Task<string?> SaveOneAsync(
        SignInPageSettings draft, byte[]? upload, bool removeBackground, string actor, string? address, CancellationToken ct)
    {
        var next = draft with { Background = removeBackground ? null : Current.Background, Dim = Math.Clamp(draft.Dim, SignInPageSettings.MinDim, SignInPageSettings.MaxDim) };
        if (next.Layout is not (SignInPageSettings.LayoutClassic or SignInPageSettings.LayoutSsoFirst or SignInPageSettings.LayoutSsoOnly))
        {
            return "Choose a layout.";
        }

        if (new[] { next.ResetUrl, next.ForgotUsernameUrl, next.RegisterUrl }.Any(url => url is not null && !SignInPageSettings.IsLink(url)))
        {
            return "Links start with https:// or http://.";
        }

        if (upload is not null)
        {
            if (Profiles.AvatarFiles.Sniff(upload) is not { } extension)
            {
                return "Choose a complete JPEG, PNG, GIF or WebP image of at most 5 MB.";
            }

            // Named by content, so the address changes with the photo and can be cached for good.
            var name = Convert.ToHexStringLower(SHA256.HashData(upload))[..20] + extension;
            Directory.CreateDirectory(Folder);
            await File.WriteAllBytesAsync(Path.Combine(Folder, name), upload, ct);
            next = next with { Background = name };
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var row = await db.Settings.FindAsync([Key], ct);
        if (row is null)
        {
            db.Settings.Add(row = new Setting { Key = Key });
        }

        row.Value = JsonSerializer.Serialize(next);
        row.UpdatedAt = time.GetUtcNow();
        AuditLog.Add(db, actor, "settings.signin.page", $"layout {next.Layout}, {(next.Background is null ? "no " : string.Empty)}background", address);
        await db.SaveChangesAsync(ct);

        var previous = Current.Background;
        Current = next;
        if (previous != next.Background && Find(previous) is { } old)
        {
            try
            {
                File.Delete(old.Path);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // Being served right now; nothing refers to it any more.
            }
        }

        return null;
    }

    /// <summary>The stored photo and its content type, or null. Only names this class writes are found.</summary>
    public (string Path, string ContentType)? Find(string? file)
    {
        if (file is null || !FileName().IsMatch(file))
        {
            return null;
        }

        var path = Path.Combine(Folder, file);
        var type = Path.GetExtension(file) switch { ".png" => "image/png", ".jpg" => "image/jpeg", ".gif" => "image/gif", _ => "image/webp" };
        return File.Exists(path) ? (path, type) : null;
    }

    [GeneratedRegex("^[0-9a-f]{20}\\.(png|jpg|gif|webp)$")]
    private static partial Regex FileName();
}
