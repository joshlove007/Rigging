using System.Globalization;
using System.Text.RegularExpressions;

namespace Rigging.Contracts;

/// <summary>
/// SHIP Directory (Samba AD and the SHIP broker in one container), which SHIP's setup links to (OwnWaters contract C28).
/// Kept apart from <see cref="Recipe.All"/>: it takes a directory name and a first person instead of a project name and
/// one port, and its project and container are always <see cref="Project"/>, the name SHIP's own commands use.
/// </summary>
/// <param name="Image">The image, pinned by digest; null while SHIP Directory has none published, so nothing installs it.</param>
public sealed partial record DirectoryRecipe(string? Image)
{
    public const string Project = "ship-directory";

    /// <summary>Plain LDAP (with StartTLS). Not published unless the admin asks: LDAPS is enough for most apps.</summary>
    public const int LdapPort = 389;

    public const int LdapsPort = 636;

    /// <summary>
    /// The longest directory name. SHIP Directory puts it in its certificate authority's name, which OpenSSL limits to 64
    /// characters, so a longer one never starts.
    /// </summary>
    public const int MaxRealm = 44;

    public const string RealmRule =
        "Lowercase letters, numbers and dashes in at least two parts, such as home.example.com; at most 44 characters.";

    public const string FirstUserRule =
        "Up to 20 lowercase letters, numbers, dots and dashes, starting with a letter and not ending in a dot, such as ann.";

    /// <summary>The one this build installs. SHIP Directory has no published image yet.</summary>
    public static DirectoryRecipe Current { get; } = new((string?)null);

    // Names the domain already has, which would stop the first start.
    private static readonly HashSet<string> TakenNames = new(StringComparer.Ordinal)
    {
        "administrator", "administrators", "guest", "guests", "users", "krbtgt", "replicator", "dnsadmins", "dnsupdateproxy",
        "iis_iusrs", "svc-ship",
    };

    /// <summary>Whether this can name a directory. It goes into the compose file as it is, so nothing else gets through.</summary>
    public static bool IsRealm(string? realm)
    {
        if (realm is not { Length: > 0 and <= MaxRealm } || !Realm().IsMatch(realm))
        {
            return false;
        }

        // The first part is also the short (NetBIOS) name: it can't be the server's own (dc1), and a number as the last part
        // means an address was typed.
        var parts = realm.Split('.');
        var shortName = parts[0].Replace("-", "", StringComparison.Ordinal);
        return shortName[..Math.Min(shortName.Length, 15)] is not ("dc1" or "builtin") && !parts[^1].All(char.IsAsciiDigit);
    }

    /// <summary>Whether this can be the first person's user name.</summary>
    public static bool IsFirstUser(string? name) => name is not null && FirstUser().IsMatch(name) && !TakenNames.Contains(name);

    /// <param name="ldap">The host port for plain LDAP, or null not to publish it.</param>
    public static bool ArePorts(int? ldap, int ldaps) =>
        ldaps is >= 1 and <= 65535 && (ldap is null || (ldap is >= 1 and <= 65535 && ldap != ldaps));

    /// <summary>The compose text to install.</summary>
    /// <exception cref="ArgumentException">A value isn't usable.</exception>
    /// <exception cref="InvalidOperationException">There's no image yet.</exception>
    public string Compose(string realm, string firstUser, int? ldap, int ldaps)
    {
        var image = Image ?? throw new InvalidOperationException("SHIP Directory has no published image yet.");
        return Preview(image, realm, firstUser, ldap, ldaps);
    }

    /// <summary>The compose text as it would be, to read, also while there's no image yet.</summary>
    public static string Preview(string? image, string realm, string firstUser, int? ldap, int ldaps)
    {
        if (!IsRealm(realm))
        {
            throw new ArgumentException("Not a directory name.", nameof(realm));
        }

        if (!IsFirstUser(firstUser))
        {
            throw new ArgumentException("Not a user name.", nameof(firstUser));
        }

        if (!ArePorts(ldap, ldaps))
        {
            throw new ArgumentException("Two different ports from 1 to 65535.", nameof(ldap));
        }

        using var stream = typeof(DirectoryRecipe).Assembly.GetManifestResourceStream("Rigging.Contracts.Library.Directory.ship-directory.yaml")!;
        using var reader = new StreamReader(stream);
        var template = reader.ReadToEnd().ReplaceLineEndings("\n");
        if (ldap is null)
        {
            template = template.Replace("      - \"{{ldap}}:389\"\n", "", StringComparison.Ordinal);
        }

        return template
            .Replace("{{image}}", image ?? "(not published yet)", StringComparison.Ordinal)
            .Replace("{{realm}}", realm, StringComparison.Ordinal)
            .Replace("{{firstUser}}", firstUser, StringComparison.Ordinal)
            .Replace("{{ldap}}", ldap?.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
            .Replace("{{ldaps}}", ldaps.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal);
    }

    /// <summary>
    /// The ports in <paramref name="compose"/> when it is exactly this recipe with usable values, otherwise null. Anything
    /// else isn't deployed.
    /// </summary>
    public (int? Ldap, int Ldaps)? Read(string project, string compose)
    {
        ArgumentNullException.ThrowIfNull(compose);
        if (Image is null || project != Project
            || Values().Match(compose) is not { Success: true } match
            || !int.TryParse(match.Groups["ldaps"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var ldaps))
        {
            return null;
        }

        int? ldap = null;
        if (match.Groups["ldap"] is { Success: true } plain)
        {
            if (!int.TryParse(plain.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var port))
            {
                return null;
            }

            ldap = port;
        }

        var (realm, firstUser) = (match.Groups["realm"].Value, match.Groups["firstUser"].Value);
        return IsRealm(realm) && IsFirstUser(firstUser) && ArePorts(ldap, ldaps) && Compose(realm, firstUser, ldap, ldaps) == compose
            ? (ldap, ldaps)
            : null;
    }

    /// <summary>
    /// 389 and 636, or for one a container already publishes, 3890 or 6360 and up. The first counts only if plain LDAP is
    /// published.
    /// </summary>
    public static (int Ldap, int Ldaps) FreePorts(InventorySnapshot? inventory)
    {
        var used = inventory?.Containers.SelectMany(c => c.Ports).Select(p => p.HostPort).ToHashSet() ?? [];
        return (Free(used, LdapPort, 3890), Free(used, LdapsPort, 6360));

        static int Free(HashSet<int> used, int usual, int other)
        {
            if (!used.Contains(usual))
            {
                return usual;
            }

            while (used.Contains(other) && other < 65535)
            {
                other++;
            }

            return other;
        }
    }

    /// <summary>
    /// Why another container on the host stops this install, or null. The app's own containers are left to the check for a
    /// project that's already there. A program outside Docker on a port only shows when the deploy fails.
    /// </summary>
    public static string? Conflict(IReadOnlyList<ContainerInfo> containers, int? ldap, int ldaps)
    {
        ArgumentNullException.ThrowIfNull(containers);
        var others = containers.Where(c => c.Compose?.Project != Project).ToList();
        if (others.Any(c => c.Name == Project))
        {
            return $"This computer already has a container called {Project}. Remove or rename it, then install again.";
        }

        foreach (var port in ((int?[])[ldap, ldaps]).OfType<int>())
        {
            if (others.FirstOrDefault(c => c.Ports.Any(p => p.HostPort == port && p.Protocol == "tcp")) is { } holder)
            {
                return $"Port {port} is already used by the container {holder.Name}. Pick another port.";
            }
        }

        return null;
    }

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\z")]
    private static partial Regex Realm();

    [GeneratedRegex(@"^[a-z]([a-z0-9._-]{0,18}[a-z0-9_-])?\z")]
    private static partial Regex FirstUser();

    [GeneratedRegex("SD_REALM: \"(?<realm>[^\"\n]*)\"\n\\s+SD_FIRST_USER: \"(?<firstUser>[^\"\n]*)\"\n\\s+ports:\n(\\s+- \"(?<ldap>[0-9]{1,5}):389\"\n)?\\s+- \"(?<ldaps>[0-9]{1,5}):636\"\n")]
    private static partial Regex Values();
}
