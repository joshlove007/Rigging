using System.Text.RegularExpressions;
using Rigging.Contracts;

namespace Rigging.Agent.Acme;

/// <summary>
/// The agent's side of <c>cert.issue</c>: checks the control plane's request, finds the DNS-01 solver for its names and
/// hands the order to the ACME client (<see cref="IAcmeIssuer"/>). The CSR is checked to list exactly the names asked
/// for, so the control plane can't get a certificate for names it didn't say. No DNS credential ever leaves the agent.
/// </summary>
/// <param name="solverFor">The solver for these names and zone hint, or null when this agent manages none of them.</param>
/// <param name="directory">The directory for a real certificate (<c>cert.issue</c>).</param>
/// <param name="staging">The one for a test order (<c>cert.issue.test</c>).</param>
/// <param name="noRealOrders">Why this agent orders no real certificate, or null. Test orders still go.</param>
internal sealed partial class CertIssueOperation(
    IAcmeIssuer issuer, Func<IReadOnlyList<string>, string?, IDnsChallengeSolver?> solverFor, Uri directory, Uri? staging = null,
    string? noRealOrders = null)
{
    /// <summary>The ACME directory it orders real certificates from.</summary>
    internal Uri Directory => directory;

    /// <summary>The one a test order goes to.</summary>
    internal Uri StagingDirectory => staging ?? AcmeDirectories.LetsEncryptStaging;

    public static readonly Uri LetsEncrypt = new("https://acme-v02.api.letsencrypt.org/directory");

    /// <summary>Whether the arguments are worth reading at all (shapes and sizes only).</summary>
    public static bool IsValid(CertIssueArgs? args) =>
        args is { CsrDer.Length: > 0 and <= CertIssueArgs.MaxCsrBytes * 2, Names: { Count: > 0 and <= CertIssueArgs.MaxNames } names, Challenge.Length: <= 32 }
        && (args.ZoneHint?.Length ?? 0) <= 253
        && names.All(n => n is { Length: > 0 and <= 253 } && NameShape().IsMatch(SigningRequests.Normalize(n)));

    public Task<CertIssueResult> IssueAsync(CertIssueArgs args, CancellationToken ct) =>
        noRealOrders is { } why
            ? Task.FromResult(new CertIssueResult(false, null, null, CertIssueCodes.OldStagingSetting, why))
            : OrderAsync(args, directory, ct);

    /// <summary>The same order at the staging service, whose certificates nothing trusts.</summary>
    public Task<CertIssueResult> IssueTestAsync(CertIssueArgs args, CancellationToken ct) => OrderAsync(args, StagingDirectory, ct);

    private async Task<CertIssueResult> OrderAsync(CertIssueArgs args, Uri from, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Challenge != CertIssueArgs.Dns01)
        {
            return Refused(CertIssueCodes.ChallengeNotSupported, "Only the dns-01 challenge is offered.");
        }

        byte[] der;
        try
        {
            der = Convert.FromBase64String(args.CsrDer);
        }
        catch (FormatException)
        {
            return Refused(CertIssueCodes.BadCsr, "The signing request isn't base64.");
        }

        if (der.Length > CertIssueArgs.MaxCsrBytes)
        {
            return Refused(CertIssueCodes.BadCsr, "The signing request is too large.");
        }

        if (SigningRequests.DnsNames(der) is not { } listed)
        {
            return Refused(CertIssueCodes.BadCsr, SigningRequests.Problem(der) ?? "The signing request can't be read.");
        }

        var names = args.Names.Select(SigningRequests.Normalize).Distinct(StringComparer.Ordinal).ToList();
        if (!SigningRequests.SameNames(listed, names))
        {
            return Refused(CertIssueCodes.NamesMismatch, "The signing request doesn't list exactly the names asked for.");
        }

        if (solverFor(names, args.ZoneHint is { } hint ? SigningRequests.Normalize(hint) : null) is not { } solver)
        {
            return Refused(CertIssueCodes.DnsNotSetUp, "This agent doesn't manage DNS for all of these names.");
        }

        var result = await issuer.IssueAsync(new AcmeOrder(der, names, from), solver, ct);
        if (result.Ok)
        {
            return result.ChainPem is { Length: > 0 } chain
                ? new CertIssueResult(true, chain, result.NotAfter)
                : Refused(CertIssueCodes.Failed, "The certificate authority's answer had no certificate.");
        }

        var code = result.ErrorCode is { Length: > 0 and <= 64 } c && CodeShape().IsMatch(c) ? c : CertIssueCodes.Failed;
        return Refused(code, result.Message is { Length: > 0 } m ? m[..Math.Min(m.Length, 300)] : "The certificate couldn't be issued.");
    }

    private static CertIssueResult Refused(string code, string message) => new(false, null, null, code, message);

    // A DNS name, or a wildcard as the whole first label; lower case after Normalize.
    [GeneratedRegex("^(\\*\\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9-]{2,63}$")]
    private static partial Regex NameShape();

    // ACME problem types keep their case (acme.rateLimited).
    [GeneratedRegex("^[a-z][a-z0-9-]*(\\.[A-Za-z0-9-]+)*$")]
    private static partial Regex CodeShape();
}
