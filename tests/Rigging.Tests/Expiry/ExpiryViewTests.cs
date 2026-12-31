using Rigging.Contracts;
using Rigging.Web.Components.Parts;
using Rigging.Web.Expiry;
using Rigging.Web.Status;
using Rigging.Tests.Status;
using static Rigging.Tests.Expiry.ExpiryRulesTests;

namespace Rigging.Tests.Expiry;

public sealed class ExpiryViewTests
{
    [Fact]
    public void Soon_urgent_and_expired_items_are_warnings_worst_first()
    {
        var issues = ExpiryView.Issues([Item(100, key: "ok"), Item(20, key: "soon"), Item(-1, key: "expired"), Item(null, key: "unknown")], [], Now);

        Assert.Equal([(Tone.Bad, "TLS certificate a.example.com expired 1 day ago"), (Tone.Warn, "TLS certificate a.example.com expires in 20 days")],
            issues.Select(i => (i.Tone, i.Title)));
        Assert.All(issues, i => Assert.Equal(ExpiryView.Path, i.Href));
        Assert.Equal("Used by Photos on nas.", issues[0].Detail);
    }

    [Fact]
    public void Items_that_only_list_never_warn()
    {
        Assert.Empty(ExpiryView.Issues([Item(-1, warns: false)], [], Now));
    }

    [Fact]
    public void A_certificate_the_app_status_already_flags_isnt_said_twice()
    {
        var shared = Item(10) with { Address = ["a.example.com", "b.example.com"] };
        var app = Inv.Compute(null, Inv.Host("h1", Inv.Snapshot(Inv.Container("photos")))).Single() with
        {
            Certificates = [new CertificateCheck("a.example.com", CertificateState.Expiring, 10, null, "expires in 10 days")],
        };

        Assert.Empty(ExpiryView.Issues([shared], [app], Now));
        Assert.Single(ExpiryView.Issues([shared], [], Now));
    }

    [Fact]
    public void Many_warnings_on_the_overview_become_one_line()
    {
        var issues = ExpiryView.Issues([.. Enumerable.Range(1, 5).Select(i => Item(i * 4, key: $"k{i}"))], [], Now);

        var summary = Assert.Single(ExpiryView.Summary(issues));
        Assert.Equal("5 certificates and secrets expire soon", summary.Title);
        Assert.Equal(Tone.Bad, summary.Tone);
        Assert.EndsWith("and 2 more.", summary.Detail, StringComparison.Ordinal);
        Assert.Equal(3, ExpiryView.Summary([.. issues.Take(3)]).Count);
    }
}
