using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Rigging.Web.Auth.Profiles;

/// <summary>
/// Profile pictures stored in <c>&lt;DataPath&gt;/avatars</c> and served to signed-in admins at <c>/avatars/&lt;file&gt;</c>
/// (copied from HomePort). Synced pictures get a random name; pictures people upload themselves start with
/// <see cref="UploadPrefix"/>, which is how sync tells a hand-picked picture from its own.
/// </summary>
internal sealed partial class AvatarFiles(string dataPath)
{
    public const string UploadPrefix = "upload-";

    public const int MaxBytes = 5 * 1024 * 1024;

    public string Folder => System.IO.Path.GetFullPath(System.IO.Path.Combine(dataPath, "avatars"));

    /// <summary>The file extension for a complete, well-formed JPEG, PNG, GIF or WebP image (checked from its bytes, see <see cref="ImageCheck"/>), or null for anything else.</summary>
    public static string? Sniff(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length is 0 or > MaxBytes)
        {
            return null;
        }

        var extension = bytes switch
        {
            [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, ..] => ".png",
            [0xFF, 0xD8, 0xFF, ..] => ".jpg",
            [0x47, 0x49, 0x46, 0x38, ..] => ".gif",
            [0x52, 0x49, 0x46, 0x46, _, _, _, _, 0x57, 0x45, 0x42, 0x50, ..] => ".webp",
            _ => null,
        };
        return extension is not null && ImageCheck.IsWellFormed(bytes, extension) ? extension : null;
    }

    /// <summary>The page address of a stored picture, or null.</summary>
    public static string? UrlOf(string? file) => file is not null && FileName().IsMatch(file) ? "/avatars/" + file : null;

    public static bool IsUpload(string? file) => file?.StartsWith(UploadPrefix, StringComparison.Ordinal) == true;

    /// <summary>Whether <paramref name="file"/> is there and holds exactly <paramref name="bytes"/>.</summary>
    public bool Holds(string file, byte[] bytes) =>
        Find(file) is { } found && File.ReadAllBytes(found.Path).AsSpan().SequenceEqual(bytes);

    /// <summary>Writes the picture under a new random name and returns it, or null when it isn't a supported image.</summary>
    public async Task<string?> SaveAsync(byte[] bytes, bool upload, CancellationToken cancellationToken)
    {
        if (Sniff(bytes) is not { } extension)
        {
            return null;
        }

        var name = (upload ? UploadPrefix : string.Empty) + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)) + extension;
        Directory.CreateDirectory(Folder);
        await File.WriteAllBytesAsync(System.IO.Path.Combine(Folder, name), bytes, cancellationToken);
        return name;
    }

    /// <summary>The stored file and its content type, or null when there's no such picture.</summary>
    public (string Path, string ContentType)? Find(string file)
    {
        if (!FileName().IsMatch(file))
        {
            return null;
        }

        var path = System.IO.Path.Combine(Folder, file);
        var type = System.IO.Path.GetExtension(file) switch { ".png" => "image/png", ".jpg" => "image/jpeg", ".gif" => "image/gif", _ => "image/webp" };
        return File.Exists(path) ? (path, type) : null;
    }

    /// <summary>Removes a picture nobody uses any more. A file that's busy (being served on Windows) stays.</summary>
    public void Delete(string? file)
    {
        if (file is not null && FileName().IsMatch(file))
        {
            try
            {
                File.Delete(System.IO.Path.Combine(Folder, file));
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // A leftover file is harmless: nothing refers to it any more.
            }
        }
    }

    [GeneratedRegex("^(upload-)?[0-9a-f]{32}\\.(png|jpg|gif|webp)$")]
    private static partial Regex FileName();
}
