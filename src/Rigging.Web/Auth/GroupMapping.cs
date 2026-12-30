using System.Text.Json;

namespace Rigging.Web.Auth;

/// <summary>A person's groups (or Entra app roles) from one source, and whether the list is known to be incomplete.</summary>
internal sealed record GroupList(IReadOnlyList<string> Groups, bool Incomplete)
{
    public static readonly GroupList Empty = new([], false);
}

/// <summary>
/// Maps groups to a role the way the OwnWaters sign-in profile's §2.5 says (docs/design-signin.md §4): one table per
/// source, values compared with ASCII-only case-insensitivity (no trimming, no Unicode folding, so look-alike characters
/// never match), the highest role wins, and an incomplete list means no role at all.
/// </summary>
internal static class GroupMapping
{
    /// <summary>Rigging's roles, highest first. Only Admin today.</summary>
    public static readonly IReadOnlyList<string> RoleOrder = [SignInSettings.AdminRole];

    /// <summary>The highest role <paramref name="groups"/> map to in <paramref name="map"/>, or null.</summary>
    public static string? Role(IReadOnlyDictionary<string, string> map, GroupList groups, IReadOnlyList<string>? roleOrder = null)
    {
        ArgumentNullException.ThrowIfNull(map);
        ArgumentNullException.ThrowIfNull(groups);
        roleOrder ??= RoleOrder;
        if (groups.Incomplete)
        {
            return null;
        }

        var best = int.MaxValue;
        foreach (var group in groups.Groups)
        {
            foreach (var (key, role) in map)
            {
                var rank = IndexOf(roleOrder, role);
                if (rank >= 0 && rank < best && AsciiEquals(group, key))
                {
                    best = rank;
                }
            }
        }

        return best == int.MaxValue ? null : roleOrder[best];
    }

    /// <summary>
    /// The groups from an ID token's claims: the array in <paramref name="groupClaim"/>. A marker that the mapped claim
    /// was cut short makes the list incomplete: <c>_claim_names</c> naming that claim (Entra's overage), and for a
    /// <c>groups</c> claim also Entra's <c>hasgroups</c> and SHIP's <c>_ship_groups_truncated</c>. Markers about another
    /// claim don't count (an Entra <c>roles</c> claim is complete even when <c>groups</c> overflowed). A missing claim is an
    /// empty list.
    /// </summary>
    public static GroupList FromClaims(IReadOnlyDictionary<string, JsonElement> claims, string groupClaim)
    {
        ArgumentNullException.ThrowIfNull(claims);
        var groups = groupClaim == "groups";
        var incomplete =
            (groups && claims.TryGetValue("_ship_groups_truncated", out var truncated) && truncated.ValueKind == JsonValueKind.True) ||
            (groups && claims.TryGetValue("hasgroups", out var hasGroups) && hasGroups.ValueKind == JsonValueKind.True) ||
            (claims.TryGetValue("_claim_names", out var names) && names.ValueKind == JsonValueKind.Object && names.TryGetProperty(groupClaim, out _));
        if (incomplete)
        {
            return new GroupList([], true);
        }

        if (claims.TryGetValue(groupClaim, out var roles) && roles.ValueKind == JsonValueKind.Object && groupClaim == ProviderPreset.ZitadelRoles)
        {
            // Zitadel sends its roles as an object keyed by role name.
            return new GroupList([.. roles.EnumerateObject().Select(p => p.Name)], false);
        }

        if (!claims.TryGetValue(groupClaim, out var value) || value.ValueKind != JsonValueKind.Array)
        {
            return GroupList.Empty;
        }

        return new GroupList([.. value.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!)], false);
    }

    /// <summary>Equal when every character is the same, A-Z matching a-z; nothing else folds.</summary>
    public static bool AsciiEquals(string a, string b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);
        if (a.Length != b.Length)
        {
            return false;
        }

        for (var i = 0; i < a.Length; i++)
        {
            if (Lower(a[i]) != Lower(b[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static char Lower(char c) => c is >= 'A' and <= 'Z' ? (char)(c + 32) : c;

    private static int IndexOf(IReadOnlyList<string> roles, string role)
    {
        for (var i = 0; i < roles.Count; i++)
        {
            if (string.Equals(roles[i], role, StringComparison.Ordinal))
            {
                return i;
            }
        }

        return -1;
    }
}

/// <summary>
/// An AD <c>objectGUID</c> as text (profile §6): the 36-character lower-case form in the byte order Windows and .NET use,
/// the first three groups little-endian. The same text as SHIP's <c>sub</c>, so an LDAP link and a SHIP link name the
/// same person the same way.
/// </summary>
internal static class ObjectGuids
{
    public static string ToText(ReadOnlySpan<byte> bytes) =>
        bytes.Length == 16 ? new Guid(bytes).ToString("D") : throw new ArgumentException("An objectGUID is 16 bytes.", nameof(bytes));
}
