using System.Globalization;
using System.Text;

namespace Rigging.Web.Auth.Ldap;

/// <summary>Distinguished names (RFC 4514) compared the way a directory does: case and spaces around separators don't count.</summary>
internal static class LdapNames
{
    /// <summary>
    /// A DN as a comparison key: each attribute and value trimmed and lower-cased, escapes (<c>\,</c>, <c>\2C</c>)
    /// decoded, so <c>CN=Staff, OU=Groups</c> and <c>cn=staff,ou=groups</c> give the same key. Structure stays apart from
    /// text: an unescaped <c>,</c> or <c>;</c> separates RDNs and an unescaped <c>+</c> the attributes of a multi-valued
    /// RDN (their order doesn't count), while every special character inside a value is written escaped, so
    /// <c>CN=Admins+UID=123</c> and <c>CN=Admins\+UID\=123</c> never give the same key.
    /// </summary>
    public static string NormalizeDn(string dn) =>
        string.Join(',', Rdns(dn).Select(rdn => string.Join('+', rdn
            .Select(ava => Escape(Lower(ava.Attribute)) + "=" + Escape(Lower(ava.Value)))
            .Order(StringComparer.Ordinal))));

    // ASCII only, like group matching, so a look-alike letter never folds into a plain one.
    private static string Lower(string text) => string.Concat(text.Select(c => char.IsAsciiLetterUpper(c) ? (char)(c | 0x20) : c));

    /// <summary>
    /// The value of a DN's first RDN (a group's common name: <c>HomePort Admins</c> for <c>CN=HomePort Admins,OU=Groups,...</c>);
    /// in a multi-valued RDN its <c>cn</c>, else its first value.
    /// </summary>
    public static string? FirstValue(string dn)
    {
        foreach (var rdn in Rdns(dn))
        {
            var values = rdn.Where(a => a.Value.Length > 0).ToList();
            if (values.Count > 0)
            {
                return values.FirstOrDefault(a => a.Attribute.Equals("cn", StringComparison.OrdinalIgnoreCase)) is { Value: { } cn } && cn.Length > 0 ? cn : values[0].Value;
            }
        }

        return null;
    }

    /// <summary>Whether <paramref name="text"/> looks like a DN (<c>attribute=value</c>) rather than a plain group name.</summary>
    public static bool IsDn(string text) => text.Contains('=', StringComparison.Ordinal);

    /// <summary>
    /// The domain a DN is in: its trailing <c>DC=</c> RDNs (<c>DC=corp,DC=example</c> for
    /// <c>CN=pia,OU=People,DC=corp,DC=example</c>), or null when it has none.
    /// </summary>
    public static string? DomainRoot(string dn)
    {
        var rdns = Rdns(dn);
        var start = rdns.Count;
        while (start > 0 && rdns[start - 1] is [var only] && only.Attribute.Equals("dc", StringComparison.OrdinalIgnoreCase) && only.Value.Length > 0)
        {
            start--;
        }

        return start == rdns.Count ? null : string.Join(',', rdns.Skip(start).Select(rdn => "DC=" + Rfc4514Value(rdn[0].Value)));
    }

    // A value written back into a DN, with the characters RFC 4514 reserves escaped. Internal for the profile's vectors.
    internal static string Rfc4514Value(string value)
    {
        var builder = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c is ',' or '+' or '"' or '\\' or '<' or '>' or ';' or '=' || (i == 0 && c is '#' or ' ') || (i == value.Length - 1 && c == ' '))
            {
                builder.Append('\\');
            }

            builder.Append(c);
        }

        return builder.ToString();
    }

    // Every character RFC 4514 gives a meaning, plus '=', written with a backslash; nothing else is.
    private static string Escape(string text)
    {
        var builder = new StringBuilder(text.Length);
        foreach (var c in text)
        {
            if (c is ',' or '+' or '=' or '\\' or ';' or '"' or '<' or '>' or '#')
            {
                builder.Append('\\');
            }

            builder.Append(c);
        }

        return builder.ToString();
    }

    /// <summary>
    /// The RDNs of a DN in order, each a list of attribute and decoded value (trimmed). Malformed parts are kept as they
    /// are rather than refused: a key that matches nothing is harmless.
    /// </summary>
    private static List<List<(string Attribute, string Value)>> Rdns(string dn)
    {
        var rdns = new List<List<(string, string)>>();
        var current = new List<(string, string)>();
        var attribute = new StringBuilder();
        var value = new StringBuilder();
        var bytes = new List<byte>();
        var inValue = false;

        // "\C3\A9" is UTF-8 for "é": hex escapes are collected as bytes and decoded together.
        void Flush()
        {
            if (bytes.Count > 0)
            {
                (inValue ? value : attribute).Append(Encoding.UTF8.GetString([.. bytes]));
                bytes.Clear();
            }
        }

        void EndAttribute()
        {
            Flush();
            current.Add((attribute.ToString().Trim(), value.ToString().Trim()));
            attribute.Clear();
            value.Clear();
            inValue = false;
        }

        for (var i = 0; i < dn.Length; i++)
        {
            var c = dn[i];
            if (c == '\\' && i + 2 < dn.Length && char.IsAsciiHexDigit(dn[i + 1]) && char.IsAsciiHexDigit(dn[i + 2]))
            {
                bytes.Add(byte.Parse(dn.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                i += 2;
                continue;
            }

            Flush();
            if (c == '\\' && i + 1 < dn.Length)
            {
                (inValue ? value : attribute).Append(dn[++i]);
            }
            else if (c is ',' or ';')
            {
                EndAttribute();
                rdns.Add(current);
                current = [];
            }
            else if (c == '+')
            {
                EndAttribute();
            }
            else if (c == '=' && !inValue)
            {
                inValue = true;
            }
            else
            {
                (inValue ? value : attribute).Append(c);
            }
        }

        Flush();
        if (attribute.Length > 0 || value.Length > 0 || current.Count > 0)
        {
            EndAttribute();
            rdns.Add(current);
        }

        return rdns;
    }
}
