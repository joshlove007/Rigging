using System.DirectoryServices.Protocols;
using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;

namespace Rigging.Web.Auth.Ldap;

/// <summary>
/// How the directory is reached (the gateway is copied from HomePort): over LDAPS or StartTLS only, certificates always
/// checked.
/// </summary>
internal sealed record LdapSettings(string[] Hosts, int Port, bool StartTls = false, string DirectoryType = LdapSettings.ActiveDirectory)
{
    public const string ActiveDirectory = "activeDirectory";

    public bool UseSsl => !StartTls;
    public bool UseStartTls => StartTls;
    public bool VerifyCertificate { get; } = true;

    public (string[] Hosts, int Port, bool UseSsl) Endpoints() => (Hosts, Port, UseSsl);

    /// <summary>
    /// <c>ldaps://host[:port]</c> (with StartTLS, <c>ldap://</c>) or <c>host[:port]</c> entries; only the first port
    /// counts. Null when there are none or one isn't usable, so nothing is ever sent unencrypted.
    /// </summary>
    public static LdapSettings? From(IEnumerable<string> entries, bool startTls = false, string? directoryType = null)
    {
        var scheme = startTls ? "ldap" : "ldaps";
        var uris = new List<Uri>();
        foreach (var entry in entries)
        {
            var text = entry.Contains("://", StringComparison.Ordinal) ? entry : scheme + "://" + entry;
            if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.Scheme != scheme || uri.Host.Length == 0 || uri.PathAndQuery is not ("" or "/"))
            {
                return null;
            }

            uris.Add(uri);
        }

        return uris.Count == 0 ? null : new LdapSettings(
            [.. uris.Select(u => u.IdnHost)], uris[0].Port > 0 ? uris[0].Port : startTls ? 389 : 636, startTls, directoryType ?? ActiveDirectory);
    }
}

internal enum LdapBindStatus
{
    Ok,
    InvalidCredentials,
    Unreachable,
    Failed,
}

/// <summary>
/// What to read after a successful bind: the entry at <see cref="Dn"/>, or a search for <see cref="LoginName"/> under
/// <see cref="BaseDn"/>. <see cref="Attributes"/> are further text attributes to read (the identity mapping's);
/// <see cref="Groups"/>, when set, also reads the groups the person is in.
/// </summary>
internal sealed record LdapLookup(
    string? Dn, string? LoginName, string BaseDn, bool IncludePhoto, IReadOnlyList<string>? Attributes = null, LdapGroupQuery? Groups = null,
    string? Filter = null);

/// <summary>
/// Read the person's groups (<see cref="LdapGroupReader"/>), at most <see cref="Limit"/> of them.
/// <see cref="Nested"/> (Active Directory only) follows nested groups with the LDAP_MATCHING_RULE_IN_CHAIN rule
/// (OID 1.2.840.113556.1.4.1941).
/// </summary>
internal sealed record LdapGroupQuery(bool Nested, int Limit = LdapGroupQuery.DefaultLimit)
{
    public const int DefaultLimit = 1000;
}

/// <summary>One directory group: its DN and the names it goes by (<c>cn</c>, <c>sAMAccountName</c>).</summary>
internal sealed record LdapGroup(string Dn, IReadOnlyList<string> Names);

/// <summary>The groups read for a person. <see cref="Truncated"/>: there were more than the query's limit.</summary>
internal sealed record LdapGroups(IReadOnlyList<LdapGroup> Items, bool Truncated = false);

/// <summary>
/// <see cref="PhotoRead"/>: the photo attributes were asked for, so a null <see cref="Photo"/> means the person has none.
/// <see cref="Values"/>: every text attribute read from the entry (all values of each, attribute names case-insensitive),
/// or null when the entry's attributes weren't read. <see cref="Groups"/>: the person's groups when they were asked for
/// and could be read, else null. <see cref="DirectoryObjectId"/>: the entry's own id (Active Directory's <c>objectGUID</c>,
/// OpenLDAP's <c>entryUUID</c>) when it has one.
/// </summary>
internal sealed record LdapPerson(
    string? Email, string? DisplayName, byte[]? Photo, bool PhotoRead = false, IReadOnlyDictionary<string, string[]>? Values = null, LdapGroups? Groups = null,
    Guid? DirectoryObjectId = null, string Dn = "");

/// <summary><see cref="Error"/> is the directory's own message (never contains the password); <see cref="Server"/> the configured host that answered (or was tried last).</summary>
internal sealed record LdapBindResult(LdapBindStatus Status, string? Error = null, LdapPerson? Person = null, string? Server = null);

/// <summary>
/// The only code that talks to the directory, through System.DirectoryServices.Protocols: one connection per configured
/// server in order until one answers, one bind, optionally one lookup. Tests replace it with a fake (registered in DI), which is why its method is virtual.
/// <para>
/// TLS certificates (LDAPS and StartTLS) are always checked unless an admin turned that off on Windows. With an
/// uploaded CA (<see cref="LdapCertificateAuthority"/>) the directory's certificate must chain to it and match the
/// host name: on Windows a managed check answers the library's certificate callback; on Linux that callback isn't
/// supported by OpenLDAP, so the CA goes to OpenLDAP as its trusted-certificates folder in a fresh TLS context for
/// this connection, and OpenLDAP does the chain and host name checks. On Linux the check can't be turned off.
/// </para>
/// </summary>
internal class LdapGateway(LdapCertificateAuthority? authority = null)
{
    private const int InvalidCredentialsCode = 49;
    private const int ServerDownCode = 81;
    private const int TimeoutCode = 85;
    private const int ConnectErrorCode = 91;

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Binds as <paramref name="name"/> (anonymously when empty) and, if asked, reads one person's attributes. The
    /// library's calls block and can't be interrupted, so they run on a worker that owns the connection; cancelling stops
    /// the wait at once (an <see cref="OperationCanceledException"/>), while the worker finishes on its own and only then
    /// closes its connection. It tries no further servers once cancelled.
    /// </summary>
    public virtual Task<LdapBindResult> BindAsync(LdapSettings settings, string name, string password, LdapLookup? lookup, CancellationToken cancellationToken) =>
        Task.Run(() => Bind(settings, name, password, lookup, cancellationToken), cancellationToken).WaitAsync(cancellationToken);

    /// <summary>True where an admin can turn the certificate check off (<see cref="LdapSettings.VerifyCertificate"/>).</summary>
    public static bool CanSkipCertificateCheck => OperatingSystem.IsWindows();

    /// <summary>The blocking work behind <see cref="BindAsync"/>, on its worker thread. Virtual for tests of the wait.</summary>
    internal virtual LdapBindResult Bind(LdapSettings settings, string name, string password, LdapLookup? lookup, CancellationToken cancellationToken)
    {
        // A name with an empty password is an "unauthenticated" bind (RFC 4513 §5.1.2), which Active Directory answers with
        // success without checking anything. Never sent, whoever asks (OwnWaters sign-in profile §4).
        if (name.Length > 0 && password.Length == 0)
        {
            return new LdapBindResult(LdapBindStatus.InvalidCredentials, "An empty password is never sent to the directory");
        }

        var (hosts, port, useSsl) = settings.Endpoints();
        if (hosts.Length == 0)
        {
            return new LdapBindResult(LdapBindStatus.Unreachable, "No LDAP host is configured");
        }

        var trust = LdapTrust.None;
        if (useSsl || settings.UseStartTls)
        {
            // On Linux OpenLDAP reads the CA from its folder; Windows checks in managed code and needs no folder.
            trust = authority?.GetConnectionTrust() ?? LdapTrust.None;
            if (trust.State == LdapTrustState.Error)
            {
                // Never quietly fall back to weaker trust than the admin configured.
                return new LdapBindResult(LdapBindStatus.Failed, $"The uploaded LDAP CA certificate can't be read: {trust.Error}");
            }
        }

        // One connection per server, in the configured order, so each certificate is checked against the very server it
        // came from. The next server is only tried when this one can't be reached (a failed TLS check counts): a wrong
        // password is never tried twice.
        LdapBindResult? result = null;
        foreach (var host in hosts)
        {
            result = BindTo(host, port, useSsl, settings, trust, name, password, lookup);
            if (result.Status != LdapBindStatus.Unreachable || cancellationToken.IsCancellationRequested)
            {
                break;
            }
        }

        return result!;
    }

    private static LdapBindResult BindTo(
        string host, int port, bool useSsl, LdapSettings settings, LdapTrust trust, string name, string password, LdapLookup? lookup)
    {
        var refused = new StrongBox<bool>();
        try
        {
            using var connection = new LdapConnection(new LdapDirectoryIdentifier([host], port, fullyQualifiedDnsHostName: false, connectionless: false));
            connection.Timeout = Timeout;
            connection.SessionOptions.ProtocolVersion = 3;
            connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
            if (useSsl || settings.UseStartTls)
            {
                CheckCertificates(connection, settings, host, trust, refused);
            }

            if (useSsl)
            {
                connection.SessionOptions.SecureSocketLayer = true;
            }
            else if (settings.UseStartTls)
            {
                if (!OperatingSystem.IsWindows())
                {
                    // On Linux .NET only hands libldap the server when it binds, so StartTLS (sent before the bind)
                    // would go to libldap's default host instead. An anonymous bind connects first (it sends no
                    // credentials, and a directory refusing anonymous binds is fine); the real bind then happens on
                    // this connection once it's encrypted.
                    connection.AuthType = AuthType.Anonymous;
                    try
                    {
                        connection.Bind();
                    }
                    catch (LdapException exception) when (exception.ErrorCode is not (ServerDownCode or TimeoutCode or ConnectErrorCode))
                    {
                    }
                    catch (DirectoryOperationException)
                    {
                        // The directory answered but refused the anonymous bind ("disallow bind_anon", result codes such
                        // as 48 or 53): connected all the same.
                    }
                }

                connection.SessionOptions.StartTransportLayerSecurity(null);
            }

            if (name.Length == 0)
            {
                connection.AuthType = AuthType.Anonymous;
                connection.Bind();
            }
            else
            {
                connection.AuthType = AuthType.Basic;
                connection.Bind(new NetworkCredential(name, password));
            }

            return new LdapBindResult(LdapBindStatus.Ok, null, lookup is null ? null : Find(connection, lookup, settings.DirectoryType), host);
        }
        catch (DirectoryException) when (refused.Value)
        {
            // Windows reports our own refusal as a local error; like a failed TLS check on Linux, try the next server.
            return new LdapBindResult(LdapBindStatus.Unreachable, $"{host}: the server's certificate isn't trusted (it must chain to the uploaded CA and name {host})", Server: host);
        }
        catch (LdapException exception)
        {
            // The library's own reason (on Linux for example "certificate verify failed (unable to get local issuer
            // certificate)") says far more than the generic message.
            var error = string.IsNullOrWhiteSpace(exception.ServerErrorMessage) ? exception.Message : $"{exception.Message} {exception.ServerErrorMessage.Trim()}";
            return exception.ErrorCode switch
            {
                InvalidCredentialsCode => new LdapBindResult(LdapBindStatus.InvalidCredentials, error, Server: host),
                ServerDownCode or TimeoutCode or ConnectErrorCode => new LdapBindResult(LdapBindStatus.Unreachable, $"{host}: {error}", Server: host),
                _ => new LdapBindResult(LdapBindStatus.Failed, error, Server: host),
            };
        }
        catch (DirectoryException exception)
        {
            return new LdapBindResult(LdapBindStatus.Failed, exception.Message, Server: host);
        }
    }

    /// <summary>Applies the certificate rules (see the class summary) to a connection to <paramref name="host"/> before its TLS handshake.</summary>
    private static void CheckCertificates(LdapConnection connection, LdapSettings settings, string host, LdapTrust trust, StrongBox<bool> refused)
    {
        if (OperatingSystem.IsWindows())
        {
            if (!settings.VerifyCertificate)
            {
                connection.SessionOptions.VerifyServerCertificate = (_, _) => true;
            }
            else if (trust is { State: LdapTrustState.Ready, Certificates: { Count: > 0 } roots })
            {
                connection.SessionOptions.VerifyServerCertificate = (_, certificate) =>
                {
                    var trusted = IsTrusted(certificate, roots, host);
                    refused.Value = !trusted;
                    return trusted;
                };
            }

            return;
        }

        if (trust is { State: LdapTrustState.Ready, Directory: { } directory })
        {
            // Options set on the connection only apply to a TLS context created after them.
            connection.SessionOptions.TrustedCertificatesDirectory = directory;
            connection.SessionOptions.StartNewTlsSessionContext();
        }
    }

    // The connection has exactly one server, so this is the name the certificate must carry.
    private static bool IsTrusted(X509Certificate certificate, X509Certificate2Collection roots, string host)
    {
        using var copy = certificate as X509Certificate2 is null ? X509CertificateLoader.LoadCertificate(certificate.GetRawCertData()) : null;
        return LdapCertificateAuthority.IsTrusted(certificate as X509Certificate2 ?? copy!, roots, host);
    }

    private static readonly string[] StandardAttributes = ["mail", "displayName"];

    private const string ObjectGuidAttribute = "objectGUID";
    private const string EntryUuidAttribute = "entryUUID";

    /// <summary>
    /// The entry's own id: Active Directory's 16-byte <c>objectGUID</c> (in the byte order .NET's <see cref="Guid"/> and
    /// AD's own tools use), else OpenLDAP's <c>entryUUID</c> text; null when neither is there or makes sense.
    /// </summary>
    internal static Guid? ObjectId(byte[]? objectGuid, string? entryUuid) =>
        objectGuid is { Length: 16 } bytes && new Guid(bytes) is var guid && guid != Guid.Empty ? guid
        : Guid.TryParse(entryUuid?.Trim(), out var uuid) && uuid != Guid.Empty ? uuid
        : null;

    private static LdapPerson? Find(LdapConnection connection, LdapLookup lookup, string directoryType)
    {
        var activeDirectory = directoryType is not ("openLdap" or "freeIpa");
        string[] groupAttributes = lookup.Groups is null ? [] : activeDirectory ? ["memberOf", "primaryGroupID"] : ["memberOf"];
        string[] text = [.. StandardAttributes.Concat(lookup.Attributes ?? []).Concat(groupAttributes).Distinct(StringComparer.OrdinalIgnoreCase)];
        string[] binary = [.. lookup.IncludePhoto ? new[] { "thumbnailPhoto", "jpegPhoto" } : [], .. lookup.Groups is not null && activeDirectory ? new[] { "objectSid" } : []];
        // The entry's own id comes with the same read: objectGUID (binary) on Active Directory, entryUUID elsewhere.
        string[] attributes = [.. text, .. binary, activeDirectory ? ObjectGuidAttribute : EntryUuidAttribute];
        var request = lookup.Dn is { Length: > 0 } dn
            ? new SearchRequest(dn, "(objectClass=*)", SearchScope.Base, attributes)
            : new SearchRequest(lookup.BaseDn, lookup.Filter ?? LdapFilter.ForLoginName(lookup.LoginName ?? string.Empty), SearchScope.Subtree, attributes) { SizeLimit = 1 };
        if (activeDirectory)
        {
            // As for group searches: without it a search at the top of the domain is answered with references too.
            request.Controls.Add(new DomainScopeControl { IsCritical = false });
        }

        try
        {
            var response = (SearchResponse)connection.SendRequest(request);
            if (response.Entries.Count == 0)
            {
                return null;
            }

            var entry = response.Entries[0];
            var values = text.ToDictionary(name => name, name => Texts(entry, name), StringComparer.OrdinalIgnoreCase);
            LdapGroups? groups = null;
            if (lookup.Groups is { } query)
            {
                var person = new LdapEntry(entry.DistinguishedName, WithRanged(entry, values),
                    Bytes(entry, "objectSid") is { } sid ? new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase) { ["objectSid"] = sid } : null);
                groups = LdapGroupReader.Read(person, lookup.BaseDn, query, directoryType, search => Search(connection, search, activeDirectory));
            }

            return new LdapPerson(
                Text(entry, "mail"), Text(entry, "displayName"), lookup.IncludePhoto ? Bytes(entry, "thumbnailPhoto") ?? Bytes(entry, "jpegPhoto") : null, lookup.IncludePhoto, values, groups,
                ObjectId(activeDirectory ? Bytes(entry, ObjectGuidAttribute) : null, activeDirectory ? null : Text(entry, EntryUuidAttribute)), entry.DistinguishedName);
        }
        catch (DirectoryException)
        {
            // The bind already succeeded; a person we can't read is still signed in, just without directory details.
            return null;
        }
    }

    /// <summary>
    /// One group search for <see cref="LdapGroupReader"/>; null when it fails (a DN that can't be read, an error). Active
    /// Directory gets the domain scope control, so a search at the top of the domain isn't answered with references to its
    /// DNS application partitions; any reference that still comes back is reported, never followed.
    /// </summary>
    private static LdapSearchResult? Search(LdapConnection connection, LdapSearch search, bool activeDirectory)
    {
        var request = new SearchRequest(search.Base, search.Filter, search.BaseOnly ? SearchScope.Base : SearchScope.Subtree, search.Attributes) { SizeLimit = search.SizeLimit };
        if (activeDirectory)
        {
            request.Controls.Add(new DomainScopeControl { IsCritical = false });
        }

        SearchResponse response;
        var sizeLimitHit = false;
        try
        {
            response = (SearchResponse)connection.SendRequest(request);
        }
        catch (DirectoryOperationException exception) when (exception.Response is SearchResponse { ResultCode: ResultCode.SizeLimitExceeded } partial)
        {
            response = partial;
            sizeLimitHit = true;
        }
        catch (DirectoryException)
        {
            return null;
        }

        var entries = response.Entries.Cast<SearchResultEntry>()
            .Select(entry => new LdapEntry(entry.DistinguishedName, WithRanged(entry, search.Attributes.ToDictionary(name => name, name => Texts(entry, name), StringComparer.OrdinalIgnoreCase))))
            .ToList();
        return new LdapSearchResult(entries, sizeLimitHit, response.References.Count > 0);
    }
    /// <summary>
    /// <paramref name="values"/> plus any attribute the server sent in ranges (Active Directory's <c>memberOf;range=0-1499</c>
    /// for a long list), under the name it came with, so <see cref="LdapGroupReader"/> sees that the plain name holds
    /// only part of the values (or none) and doesn't take it as the whole list.
    /// </summary>
    private static Dictionary<string, string[]> WithRanged(SearchResultEntry entry, Dictionary<string, string[]> values)
    {
        foreach (var name in entry.Attributes.AttributeNames.OfType<string>().Where(LdapGroupReader.IsRanged))
        {
            values[name] = Texts(entry, name);
        }

        return values;
    }

    private static string? Text(SearchResultEntry entry, string attribute) =>
        entry.Attributes.Contains(attribute) && entry.Attributes[attribute].GetValues(typeof(string)) is [string value, ..] ? value : null;

    private static string[] Texts(SearchResultEntry entry, string attribute) =>
        entry.Attributes.Contains(attribute) ? [.. entry.Attributes[attribute].GetValues(typeof(string)).OfType<string>()] : [];

    private static byte[]? Bytes(SearchResultEntry entry, string attribute) =>
        entry.Attributes.Contains(attribute) && entry.Attributes[attribute].GetValues(typeof(byte[])) is [byte[] value, ..] && value.Length > 0 ? value : null;
}

internal static class LdapFilter
{
    /// <summary>
    /// <c>(|(sAMAccountName=v)(userPrincipalName=v)(mail=v)(uid=v))</c> with <c>v</c> the login name without a
    /// <c>DOMAIN\</c> part, escaped as RFC 4515 requires.
    /// </summary>
    public static string ForLoginName(string loginName)
    {
        var slash = loginName.LastIndexOf('\\');
        var value = Escape(slash >= 0 ? loginName[(slash + 1)..] : loginName);
        return $"(|(sAMAccountName={value})(userPrincipalName={value})(mail={value})(uid={value}))";
    }

    /// <summary>
    /// Groups listing <paramref name="personDn"/> as a member. Active Directory: <c>(&amp;(objectClass=group)(member=dn))</c>,
    /// or with <paramref name="nested"/> the in-chain rule <c>member:1.2.840.113556.1.4.1941:=dn</c>, which also finds the
    /// groups those groups are in. Other directories: <c>member</c> or <c>uniqueMember</c> (groupOfNames,
    /// groupOfUniqueNames); they have no in-chain rule, so <paramref name="nested"/> is ignored.
    /// </summary>
    public static string ForGroupsOf(string personDn, string directoryType, bool nested)
    {
        var dn = Escape(personDn);
        return directoryType is "openLdap" or "freeIpa"
            ? $"(|(member={dn})(uniqueMember={dn}))"
            : nested
                ? $"(&(objectClass=group)(member:{InChainRule}:={dn}))"
                : $"(&(objectClass=group)(member={dn}))";
    }

    /// <summary>LDAP_MATCHING_RULE_IN_CHAIN, Active Directory's rule for walking nested membership.</summary>
    public const string InChainRule = "1.2.840.113556.1.4.1941";

    public static string Escape(string value)
    {
        var builder = new System.Text.StringBuilder(value.Length);
        foreach (var c in value)
        {
            _ = c switch
            {
                '\\' => builder.Append(@"\5c"),
                '*' => builder.Append(@"\2a"),
                '(' => builder.Append(@"\28"),
                ')' => builder.Append(@"\29"),
                '\0' => builder.Append(@"\00"),
                _ => builder.Append(c),
            };
        }

        return builder.ToString();
    }
}
