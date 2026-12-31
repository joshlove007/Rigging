using Microsoft.AspNetCore.DataProtection;
using Rigging.Web.Connections;
using Rigging.Web.Expiry;

namespace Rigging.Web.Certificates;

/// <summary>The certificates each HomePort lists, for Settings > Expiring. Rigging's own say that Rigging renews them.</summary>
internal sealed class HomePortCertificatesExpirySource(HomePortCertificates certificates, IDataProtectionProvider protection) : IExpirySource
{
    public const string SourceId = "homeport-certs";

    public string Id => SourceId;

    public async Task<ExpirySourceResult> ReadAsync(ExpiryReadContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);
        var items = new List<ExpiryItem>();
        var notes = new List<string>();
        foreach (var portal in (await Portals.ListAsync(context.Db, protection, ct)).Where(p => p.TokenSet))
        {
            var view = await certificates.ReadAsync(portal.Id, ct);
            if (view.Rows.Count == 0 && view.Health != CertHealth.Ok && view.Health != CertHealth.NeedsSetup)
            {
                notes.Add($"{portal.Name}'s certificates couldn't be read: {view.Message}");
            }

            foreach (var row in view.Rows)
            {
                var c = row.Certificate;
                var mine = c.IsRiggings;
                items.Add(new ExpiryItem($"{SourceId}:{portal.Id}:{c.Id}", row.Names.Count > 0 ? string.Join(", ", row.Names) : c.Id,
                    "TLS certificate",
                    [new ExpiryUse(c.UsedFor is { Count: > 0 } used ? $"{portal.Name}: {string.Join(", ", used)}" : $"{portal.Name} ({c.Id})")],
                    c.NotAfter, Lifetime: c is { NotBefore: { } from, NotAfter: { } to } ? to - from : null, Issuer: c.Issuer,
                    Note: mine ? row.Message : $"Not Rigging's: {row.Message}",
                    Action: new ExpiryAction("Open certificates", "/settings/portals#certificates"),
                    Steps: mine
                        ? ["Rigging renews it by itself. If it shows a problem, fix what it says, then press Renew now on the Portals page."]
                        : ["Renew it in HomePort, or wherever it came from."]));
            }
        }

        return new ExpirySourceResult(items, notes);
    }
}
