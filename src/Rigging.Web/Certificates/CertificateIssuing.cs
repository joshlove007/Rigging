using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.DnsRecords;
using Rigging.Web.Engine;

namespace Rigging.Web.Certificates;

/// <summary>What getting a certificate signed came to.</summary>
/// <param name="MaybeIssued">The answer was lost after the order may have gone through: it counts against Let's Encrypt's limit.</param>
/// <param name="NeedsSetup">Nothing was tried because something has to be set up first (<see cref="Message"/> says what).</param>
public sealed record IssueOutcome(
    bool Ok, string? ChainPem, string? Code, string Message, bool MaybeIssued = false, bool NeedsSetup = false, string? Host = null);

/// <summary>Gets a signing request signed. The control plane's side holds no DNS credential; tests fake this.</summary>
public interface ICertificateIssuing
{
    /// <param name="test">A test order at Let's Encrypt's staging service: never a real certificate.</param>
    Task<IssueOutcome> IssueAsync(byte[] csrDer, IReadOnlyList<string> names, bool test, CancellationToken ct);
}

/// <summary>
/// Sends the order to the agent of the host that manages DNS for the names (<c>cert.issue</c>, or <c>cert.issue.test</c>), which answers the
/// DNS-01 challenge with its own credentials.
/// </summary>
internal sealed class AgentCertificateIssuing(DnsService dns, AgentConnections agents) : ICertificateIssuing
{
    /// <summary>An ACME order waits for DNS to spread, so it gets minutes, not seconds.</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromMinutes(10);

    public async Task<IssueOutcome> IssueAsync(byte[] csrDer, IReadOnlyList<string> names, bool test, CancellationToken ct)
    {
        var first = names[0].StartsWith("*.", StringComparison.Ordinal) ? names[0][2..] : names[0];
        if (await dns.FindZoneAsync(first, ct) is not var (host, zone))
        {
            return new(false, null, null, $"No connected host manages DNS for {first}. Set up Azure DNS or DuckDNS under DNS.", NeedsSetup: true);
        }

        try
        {
            // A test is its own op, which an agent that can't test refuses instead of ordering a real certificate.
            var result = await agents.AskAsync<CertIssueResult>(host.Id, test ? AgentOps.CertIssueTest : AgentOps.CertIssue,
                new CertIssueArgs(Convert.ToBase64String(csrDer), names, CertIssueArgs.Dns01, zone), ct, Timeout);
            return result.Ok && result.ChainPem is { Length: > 0 }
                ? new(true, result.ChainPem, null, "Issued.", Host: host.Name)
                : new(false, null, result.Code, Describe(result.Code, result.Message), NeedsSetup: result.Code == CertIssueCodes.DnsNotSetUp,
                    // A timeout may come after the order was finalised: count it, to stay under Let's Encrypt's limit.
                    MaybeIssued: result.Code == "acme.timeout", Host: host.Name);
        }
        catch (AgentCallException e)
        {
            return e.Code switch
            {
                ChannelErrors.OpNotAllowed when test => new(false, null, e.Code,
                    $"Update the agent on {host.Name} to test certificates.", NeedsSetup: true, Host: host.Name),
                ChannelErrors.OpNotAllowed => new(false, null, e.Code,
                    $"The agent on {host.Name} can't get certificates yet. Update it to a version with the ACME client.", NeedsSetup: true, Host: host.Name),
                ChannelErrors.NotConnected or ChannelErrors.BadArgs or ChannelErrors.Busy =>
                    new(false, null, e.Code, AgentMessages.Describe(e.Code), Host: host.Name),
                _ => new(false, null, e.Code, $"The agent on {host.Name} didn't answer in time: the certificate may have been issued anyway.",
                    MaybeIssued: true, Host: host.Name),
            };
        }
    }

    /// <summary>Plain words for the agent's and the ACME client's codes; Let's Encrypt's own sentence follows where it helps.</summary>
    internal static string Describe(string? code, string? message) => code switch
    {
        "acme.rateLimited" => $"Let's Encrypt's rate limit was reached. {message ?? "Try again later."}",
        "acme.challenge-invalid" => $"Let's Encrypt couldn't confirm the DNS record. {message ?? ""}".Trim(),
        "acme.timeout" => "Let's Encrypt didn't finish in time. Rigging tries again later.",
        "acme.unreachable" => "The agent couldn't reach Let's Encrypt. Check that its host can reach the internet.",
        "dns.duckdns-one-txt" => "DuckDNS holds one TXT record per name, so it can't prove a name and its wildcard at once. Ask for one of them, or use Azure DNS.",
        "dns.not-propagated" => "The DNS record didn't show up in time for Let's Encrypt to see it. Rigging tries again later.",
        CertIssueCodes.OldStagingSetting => message ?? "Remove RIGGING_ACME_DIRECTORY from the agent's settings.",
        CertIssueCodes.ChallengeNotSupported => "The agent only offers the dns-01 challenge.",
        CertIssueCodes.DnsNotSetUp => "The agent doesn't manage DNS for every name. Set up DNS for them first.",
        CertIssueCodes.NamesMismatch => "HomePort's signing request didn't list exactly the names asked for, so it wasn't sent.",
        CertIssueCodes.BadCsr => "HomePort's signing request couldn't be read.",
        _ => $"Let's Encrypt didn't issue it: {message ?? "no reason given"}",
    };
}
