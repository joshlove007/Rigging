namespace Rigging.Agent.Acme;

/// <summary>
/// Gets a certificate for a CSR that someone else made, so the private key stays with whoever asked (contract C26,
/// docs/contract-certificates.md). The agent's <c>cert.issue</c> operation calls it; the real RFC 8555 client
/// implements it.
/// </summary>
internal interface IAcmeIssuer
{
    /// <summary>
    /// Runs one ACME order for <paramref name="order"/>, answering each DNS-01 challenge through
    /// <paramref name="dns"/>. Never throws for an ACME or DNS refusal: those come back as a result with an error code.
    /// </summary>
    Task<AcmeResult> IssueAsync(AcmeOrder order, IDnsChallengeSolver dns, CancellationToken ct);
}

/// <summary>What to order: the CSR as DER, exactly the names it lists, and the ACME directory to order from.</summary>
internal sealed record AcmeOrder(byte[] CsrDer, IReadOnlyList<string> Names, Uri Directory);

/// <summary>
/// The outcome of one order. When <see cref="Ok"/>, <see cref="ChainPem"/> is the full chain (leaf first) and
/// <see cref="NotAfter"/> the leaf's expiry; otherwise <see cref="ErrorCode"/> is a stable code and
/// <see cref="Message"/> a plain sentence that never repeats secrets.
/// </summary>
internal sealed record AcmeResult(bool Ok, string? ChainPem, DateTimeOffset? NotAfter, string? ErrorCode, string? Message);

/// <summary>Puts DNS-01 challenge records in place for as long as the order needs them.</summary>
internal interface IDnsChallengeSolver
{
    /// <summary>
    /// Publishes <paramref name="txtValue"/> as a TXT record at <c>_acme-challenge.</c> plus <paramref name="name"/>
    /// (for a wildcard, the name without <c>*.</c>). Disposing the result removes that value again.
    /// </summary>
    Task<IAsyncDisposable> PresentAsync(string name, string txtValue, CancellationToken ct);
}
