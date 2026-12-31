using System.Text.Json;
using System.Text.Json.Serialization;
using Rigging.Web.HomePort;

namespace Rigging.Web.Certificates;

/// <summary>One certificate as HomePort's <c>GET /certificates</c> lists it (HomePort docs/admin-api.md, "Read certificates").</summary>
public sealed record HomePortCertificate
{
    public string Id { get; init; } = "";
    public string? Owner { get; init; }
    public IReadOnlyList<string>? Names { get; init; }
    public string? Issuer { get; init; }
    public DateTimeOffset? NotBefore { get; init; }
    public DateTimeOffset? NotAfter { get; init; }
    public string? Fingerprint { get; init; }

    /// <summary><c>needs-certificate</c>, <c>expired</c>, <c>ok</c>, <c>refused</c> or <c>pending</c>.</summary>
    public string State { get; init; } = "";
    public bool InUse { get; init; }
    public IReadOnlyList<string>? UsedFor { get; init; }
    public HomePortPrevious? Previous { get; init; }
    public HomePortPending? Pending { get; init; }
    public HomePortRefusal? LastRefusal { get; init; }

    [JsonIgnore]
    public bool IsRiggings => Owner == "rigging";
}

public sealed record HomePortPrevious(IReadOnlyList<string>? Names, string? Fingerprint, DateTimeOffset? NotAfter);

public sealed record HomePortPending(string? RequestId, IReadOnlyList<string>? Names, DateTimeOffset? Expires);

public sealed record HomePortRefusal(string? Code, DateTimeOffset? Time);

/// <summary>HomePort's answer to <c>POST /certificates/requests</c>.</summary>
public sealed record HomePortSigningRequest(string? RequestId, string? Id, IReadOnlyList<string>? Names, string? Csr, DateTimeOffset? Expires);

internal sealed record HomePortCertificateList(IReadOnlyList<HomePortCertificate>? Certificates);

internal sealed record HomePortChainAnswer(bool Applied, bool Routine, HomePortCertificate? Certificate);

/// <summary>HomePort's certificate states and the codes this adapter acts on, exactly as HomePort's docs/admin-api.md has them.</summary>
public static class HomePortCertificateCodes
{
    public const string StateNeedsCertificate = "needs-certificate";
    public const string StateExpired = "expired";
    public const string StateOk = "ok";
    public const string StateRefused = "refused";
    public const string StatePending = "pending";

    public const string NotFound = "certificates.not-found";
    public const string NoPrevious = "certificates.no-previous";
    public const string RequestNotFound = "certificates.request-not-found";
    public const string RequestPending = "certificates.request-pending";
    public const string RequestUsed = "certificates.request-used";
    public const string TooManyRequests = "certificates.too-many-requests";
    public const string TooMany = "certificates.too-many";
    public const string LastOne = "certificates.last-one";
    public const string InvalidId = "certificates.invalid-id";
    public const string InvalidNames = "certificates.invalid-names";
    public const string NameNotAllowed = "certificates.name-not-allowed";
    public const string InvalidChain = "certificates.invalid-chain";
    public const string KeyMismatch = "certificates.key-mismatch";
    public const string NamesMismatch = "certificates.names-mismatch";
    public const string NotValidNow = "certificates.not-valid-now";
    public const string NotTrusted = "certificates.not-trusted";

    public const string AuthRequired = "auth.required";
    public const string TokenRefused = "auth.token-refused";
    public const string TokenRevoked = "auth.token-revoked";
    public const string TokenExpired = "auth.token-expired";
    public const string Scope = "auth.scope";
    public const string NotYours = "owner.not-yours";
    public const string InProgress = "idempotency.in-progress";
    public const string AnswerLost = "idempotency.answer-lost";
    public const string KeyReused = "idempotency.key-reused";
    public const string PreconditionFailed = "precondition-failed";
    public const string PreconditionRequired = "precondition-required";
    public const string TooLarge = "request.too-large";
    public const string RateLimited = "rate-limited";
}

internal static class HomePortCertificateJson
{
    public static T? Read<T>(JsonElement? root) where T : class
    {
        if (root is not { ValueKind: JsonValueKind.Object } element)
        {
            return null;
        }

        try
        {
            return element.Deserialize<T>(HomePortClient.CertificateJson);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
