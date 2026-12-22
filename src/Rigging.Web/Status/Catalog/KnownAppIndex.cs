using System.Text.Json;
using System.Text.Json.Serialization;

namespace Rigging.Web.Status.Catalog;

/// <summary>
/// The built-in index of common self-hosted images (<c>known-apps.json</c>, embedded). Recognition only: it names an
/// app and suggests things, it never decides what an app is wired to.
/// </summary>
public sealed class KnownAppIndex
{
    private const string ResourceName = "Rigging.Web.Status.Catalog.known-apps.json";

    private static readonly Lazy<KnownAppIndex> BuiltIn = new(LoadBuiltIn);

    private static readonly JsonSerializerOptions JsonOptions = CreateJsonOptions();

    private readonly IReadOnlyList<(ImageName Pattern, KnownApp App)> patterns;

    private KnownAppIndex(IReadOnlyList<KnownApp> apps)
    {
        Apps = apps;
        patterns = [.. apps.SelectMany(app => app.Images.Select(image => (ImageName.TryParse(image)!, app)))];
    }

    /// <summary>The index that ships with Rigging.</summary>
    public static KnownAppIndex Default => BuiltIn.Value;

    public IReadOnlyList<KnownApp> Apps { get; }

    /// <summary>Reads and checks an index; throws <see cref="InvalidDataException"/> when it isn't valid.</summary>
    public static KnownAppIndex Load(Stream json)
    {
        CatalogFile? file;
        try
        {
            file = JsonSerializer.Deserialize<CatalogFile>(json, JsonOptions);
        }
        catch (JsonException e)
        {
            throw new InvalidDataException($"The app index isn't valid: {e.Message}", e);
        }

        if (file is not { Version: 1, Apps: not null })
        {
            throw new InvalidDataException("The app index needs \"version\": 1 and an \"apps\" list.");
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var app in file.Apps)
        {
            if (string.IsNullOrWhiteSpace(app.Id) || !ids.Add(app.Id))
            {
                throw new InvalidDataException($"App id '{app.Id}' is empty or used twice.");
            }

            if (string.IsNullOrWhiteSpace(app.Name) || app.Images is not { Count: > 0 } || app.SignIn == SignInSupport.Unknown)
            {
                throw new InvalidDataException($"App '{app.Id}' needs a name, at least one image and a signIn.");
            }

            // A null entry would make FirstOrDefault ambiguous, so look for the first bad one by position.
            var badIndex = app.Images.ToList().FindIndex(i => ImageName.TryParse(i) is null);
            if (badIndex >= 0)
            {
                throw new InvalidDataException(
                    $"App '{app.Id}' has an image pattern that isn't a repository: '{app.Images[badIndex] ?? "null"}'.");
            }
        }

        return new KnownAppIndex(file.Apps);
    }

    /// <summary>The app whose longest pattern matches this image reference (tag and digest ignored), or null.</summary>
    public KnownApp? Match(string imageReference)
    {
        if (ImageName.TryParse(imageReference) is not { } image)
        {
            return null;
        }

        KnownApp? best = null;
        var bestLength = 0;
        foreach (var (pattern, app) in patterns)
        {
            var length = pattern.HasExplicitRegistry ? pattern.FullName.Length : pattern.Path.Length;
            if (length > bestLength && pattern.Matches(image))
            {
                (best, bestLength) = (app, length);
            }
        }

        return best;
    }

    /// <summary>The distinct known apps among these images, in the order first seen.</summary>
    public IReadOnlyList<KnownApp> MatchAll(IEnumerable<string> imageReferences) =>
        [.. imageReferences.Select(Match).OfType<KnownApp>().Distinct()];

    private static KnownAppIndex LoadBuiltIn()
    {
        using var stream = typeof(KnownAppIndex).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException($"The embedded resource {ResourceName} is missing.");
        return Load(stream);
    }

    private static JsonSerializerOptions CreateJsonOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            ReadCommentHandling = JsonCommentHandling.Skip,
            TypeInfoResolver = new System.Text.Json.Serialization.Metadata.DefaultJsonTypeInfoResolver(),
        };
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false));
        options.MakeReadOnly();
        return options;
    }

    private sealed record CatalogFile(int Version, IReadOnlyList<KnownApp>? Apps);
}
