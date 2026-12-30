using System.Text;

namespace Rigging.Web.Auth.Ldap;

/// <summary>One directory entry as the group reader sees it: its DN, text attributes and binary attributes (names without case).</summary>
internal sealed record LdapEntry(string Dn, IReadOnlyDictionary<string, string[]> Values, IReadOnlyDictionary<string, byte[]>? Binary = null)
{
    public string[] Texts(string attribute) => Values.TryGetValue(attribute, out var values) ? values : [];

    public byte[]? Bytes(string attribute) => Binary is not null && Binary.TryGetValue(attribute, out var value) && value.Length > 0 ? value : null;
}

/// <summary>One search: under <see cref="Base"/> (only that entry when <see cref="BaseOnly"/>), at most <see cref="SizeLimit"/> entries.</summary>
internal sealed record LdapSearch(string Base, bool BaseOnly, string Filter, string[] Attributes, int SizeLimit);

/// <summary>
/// What a search found. <see cref="SizeLimitHit"/>: there were more. <see cref="HasReferences"/>: the server pointed
/// elsewhere for part of the answer (referrals aren't followed), so the entries aren't the whole answer.
/// </summary>
internal sealed record LdapSearchResult(IReadOnlyList<LdapEntry> Entries, bool SizeLimitHit = false, bool HasReferences = false);

/// <summary>
/// Reads the groups a person is in, given a way to search the directory (<see cref="LdapGateway"/> passes its
/// connection; tests pass a stand-in). Anything that could leave the list incomplete makes it unreadable (null) or
/// <see cref="LdapGroups.Truncated"/>, and group mapping then changes nobody's group: no search base, a failed search, a
/// search answered with references, a group whose names can't be read (missing, or hidden from the lookup account),
/// an Active Directory user without a readable primary group, a membership in another domain while nested groups are on,
/// a value list sent in ranges (<c>memberOf;range=0-1499</c>), or more groups than the limits.
/// </summary>
internal static class LdapGroupReader
{
    /// <summary>At most this many groups from <c>memberOf</c> that the searches didn't find are read one by one for their names.</summary>
    public const int MaxNameReads = 200;

    /// <summary>
    /// The groups of <paramref name="person"/>: <c>memberOf</c>, the groups listing them as a member (with Active
    /// Directory's in-chain rule when <see cref="LdapGroupQuery.Nested"/>), and on Active Directory their primary group
    /// (<c>primaryGroupID</c>, usually Domain Users, which neither lists) with, when nested, the groups it's in. Active
    /// Directory searches go to the person's domain (the <c>DC=</c> part of their DN), else <paramref name="baseDn"/>.
    /// </summary>
    public static LdapGroups? Read(LdapEntry person, string? baseDn, LdapGroupQuery query, string directoryType, Func<LdapSearch, LdapSearchResult?> search)
    {
        var activeDirectory = directoryType is not ("openLdap" or "freeIpa");
        // Only sAMAccountName names an AD group: unlike cn, it's unique in the domain, so a lookalike in another OU can't
        // match. Other directories only have cn (map the DN where names aren't unique).
        string[] NameAttributes = activeDirectory ? ["sAMAccountName"] : ["cn"];
        var searchBase = activeDirectory ? LdapNames.DomainRoot(person.Dn) ?? baseDn : baseDn;
        if (string.IsNullOrWhiteSpace(searchBase))
        {
            return null;
        }

        var groups = new Dictionary<string, (string Dn, List<string> Names)>(StringComparer.Ordinal);
        var truncated = false;

        // False once the limit is reached: the list is then incomplete.
        bool Add(string dn, IEnumerable<string> names)
        {
            var key = LdapNames.NormalizeDn(dn);
            if (!groups.TryGetValue(key, out var found))
            {
                if (groups.Count >= query.Limit)
                {
                    truncated = true;
                    return false;
                }

                found = (dn, []);
                groups[key] = found;
            }

            found.Names.AddRange(names.Where(n => !string.IsNullOrWhiteSpace(n)));
            return true;
        }

        bool AddAll(LdapSearchResult result)
        {

            truncated |= result.SizeLimitHit;
            return result.Entries.All(entry => Add(entry.Dn, NameAttributes.SelectMany(entry.Texts)));
        }

        // A list sent in ranges ("memberOf;range=0-1499") isn't all there under its plain name.
        if (HasRanged(person))
        {
            return null;
        }

        // Nested groups are only followed inside the person's domain; a group in another domain could have parents there
        // that no search here finds, so with nested groups on such a membership leaves the list incomplete.
        if (activeDirectory && query.Nested && person.Texts("memberOf").Any(dn => !SameDomain(dn, person.Dn)))
        {
            return null;
        }

        foreach (var dn in person.Texts("memberOf"))
        {
            if (!Add(dn, []))
            {
                break;
            }
        }

        var listing = search(new LdapSearch(searchBase, false, LdapFilter.ForGroupsOf(person.Dn, directoryType, query.Nested), NameAttributes, query.Limit));
        if (Incomplete(listing))
        {
            return null;
        }

        AddAll(listing);

        // Every Active Directory user has a primary group; one we can't name means the list isn't the whole list.
        if (activeDirectory)
        {
            if (person.Texts("primaryGroupID") is not [var rid, ..] || PrimaryGroupSid(person.Bytes("objectSid"), rid) is not { } sid)
            {
                return null;
            }

            var primary = search(new LdapSearch(searchBase, false, $"(objectSid={EscapeBinary(sid)})", NameAttributes, 2));
            if (Incomplete(primary) || primary.Entries.Count != 1 || !NameAttributes.SelectMany(primary.Entries[0].Texts).Any(HasText))
            {
                return null;
            }

            var primaryGroup = primary.Entries[0];
            Add(primaryGroup.Dn, NameAttributes.SelectMany(primaryGroup.Texts));
            if (query.Nested)
            {
                var ancestors = search(new LdapSearch(
                    searchBase, false, $"(&(objectClass=group)(member:{LdapFilter.InChainRule}:={LdapFilter.Escape(primaryGroup.Dn)}))", NameAttributes, query.Limit));
                if (Incomplete(ancestors))
                {
                    return null;
                }

                AddAll(ancestors);
            }
        }

        // memberOf names groups the searches may not reach (outside the search base): read each one for its names.
        var unnamed = groups.Values.Where(g => g.Names.Count == 0).ToList();
        if (unnamed.Count > MaxNameReads)
        {
            truncated = true;
        }
        else
        {
            foreach (var group in unnamed)
            {
                // A group whose names the lookup account may not read (hidden by its permissions) can't be matched by name.
                var read = search(new LdapSearch(group.Dn, true, "(objectClass=*)", NameAttributes, 1));
                var names = !Incomplete(read) && read.Entries is [var entry] ? NameAttributes.SelectMany(entry.Texts).Where(HasText).ToList() : [];
                if (names.Count == 0)
                {
                    return null;
                }

                group.Names.AddRange(names);
            }
        }

        return new LdapGroups([.. groups.Values.Select(g => new LdapGroup(g.Dn, [.. g.Names.Distinct(StringComparer.OrdinalIgnoreCase)]))], truncated);
    }

    private static bool HasText(string value) => !string.IsNullOrWhiteSpace(value);

    /// <summary>
    /// An attribute name with a range option (<c>memberOf;range=0-1499</c>): Active Directory sends a long multi-valued
    /// attribute in parts, and the plain name then holds none of it.
    /// </summary>
    public static bool IsRanged(string attribute) => attribute.Contains(";range=", StringComparison.OrdinalIgnoreCase);

    private static bool HasRanged(LdapEntry entry) => entry.Values.Keys.Any(IsRanged);

    // Not the whole answer: failed, partly elsewhere (references), or a value list sent in ranges.
    private static bool Incomplete([System.Diagnostics.CodeAnalysis.NotNullWhen(false)] LdapSearchResult? result) => result is null || result.HasReferences || result.Entries.Any(HasRanged);

    private static bool SameDomain(string dn, string personDn) =>
        LdapNames.DomainRoot(dn) is { } domain && LdapNames.DomainRoot(personDn) is { } own &&
        string.Equals(LdapNames.NormalizeDn(domain), LdapNames.NormalizeDn(own), StringComparison.Ordinal);

    /// <summary>
    /// The SID of the person's primary group: their own SID (revision, count, authority, sub-authorities) with the last
    /// sub-authority, their RID, replaced by <paramref name="rid"/>. Null when either can't be read.
    /// </summary>
    internal static byte[]? PrimaryGroupSid(byte[]? personSid, string rid)
    {
        if (personSid is not { Length: >= 12 } || !uint.TryParse(rid, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var id) ||
            personSid.Length != 8 + (4 * personSid[1]) || personSid[1] < 1)
        {
            return null;
        }

        var sid = (byte[])personSid.Clone();
        BitConverter.TryWriteBytes(sid.AsSpan(sid.Length - 4), id);
        if (!BitConverter.IsLittleEndian)
        {
            sid.AsSpan(sid.Length - 4).Reverse();
        }

        return sid;
    }

    /// <summary>Every byte as <c>\xx</c>, as RFC 4515 writes binary values in a filter.</summary>
    internal static string EscapeBinary(byte[] value)
    {
        var builder = new StringBuilder(value.Length * 3);
        foreach (var b in value)
        {
            builder.Append('\\').Append(b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
        }

        return builder.ToString();
    }
}
