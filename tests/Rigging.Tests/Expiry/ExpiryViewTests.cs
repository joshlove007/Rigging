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
        var issues = ExpiryView.Combine([], [Item(100, key: "ok"), Item(20, key: "soon"), Item(-1, key: "expired"), Item(null, key: "unknown")], [], Now);

        Assert.Equal([(Tone.Bad, "TLS certificate a.example.com expired 1 day ago"), (Tone.Warn, "TLS certificate a.example.com expires in 20 days")],
            issues.Select(i => (i.Tone, i.Title)));
        Assert.All(issues, i => Assert.Equal(ExpiryView.Path, i.Href));
        Assert.Equal("Used by Photos on nas.", issues[0].Detail);
    }

    [Fact]
    public void Items_that_only_list_never_warn()
    {
        Assert.Empty(ExpiryView.Combine([], [Item(-1, warns: false)], [], Now));
    }

    [Fact]
    public void A_worse_problem_the_app_status_reports_isnt_said_twice()
    {
        var shared = Item(10) with { Address = ["a.example.com", "b.example.com"] };
        var problem = new Issue(Tone.Bad, "Certificate problem at a.example.com", "untrusted");

        var issues = ExpiryView.Combine([problem], [shared], [App(Check("a.example.com", CertificateState.Invalid, 10))], Now);

        Assert.Equal([problem], issues);
    }

    [Fact]
    public void An_urgent_warning_stands_in_for_the_milder_expires_soon()
    {
        var soon = new Issue(Tone.Warn, "Certificate for a.example.com expires soon", "in 10 days", CertificateHost: "a.example.com");
        var item = Item(10) with { Address = ["a.example.com"] };

        var issues = ExpiryView.Combine([soon], [item], [App(Check("a.example.com", CertificateState.Expiring, 10))], Now);

        var only = Assert.Single(issues);
        Assert.Equal((Tone.Bad, "TLS certificate a.example.com expires in 10 days"), (only.Tone, only.Title));
    }

    [Fact]
    public void A_certificate_renewed_since_the_hourly_check_doesnt_warn()
    {
        var stale = Item(-1) with { Address = ["a.example.com"] };
        var renewed = App(Check("a.example.com", CertificateState.Valid, 89));

        Assert.Empty(ExpiryView.Combine([], [stale], [renewed], Now));
        Assert.Equal((89, "a.example.com"), ExpiryView.NextCertificate([stale], [renewed], Now));
    }

    [Fact]
    public void Another_port_is_another_certificate()
    {
        // The live status checks port 443; Rigging's own name on 8443 is only in the expiry list.
        var own = Item(5) with { Key = "tls:own", Address = ["a.example.com:8443"] };
        var apps = new[] { App(Check("a.example.com", CertificateState.Invalid, null)) };

        Assert.Single(ExpiryView.Combine([], [own], apps, Now));
        Assert.Equal((5, "a.example.com"), ExpiryView.NextCertificate([own], apps, Now));
    }

    [Fact]
    public void The_next_certificate_uses_the_live_status_before_the_list_has_loaded()
    {
        Assert.Equal((40, "a.example.com"), ExpiryView.NextCertificate([], [App(Check("a.example.com", CertificateState.Valid, 40))], Now));
        Assert.Null(ExpiryView.NextCertificate([], [], Now));
    }

    [Fact]
    public void Many_warnings_on_the_overview_become_one_line()
    {
        IReadOnlyList<ExpiryItem> items = [.. Enumerable.Range(1, 5).Select(i => Item(i * 4, key: $"k{i}"))];

        var summary = Assert.Single(ExpiryView.Combine([], items, [], Now, fold: true));
        Assert.Equal("5 certificates and secrets expire soon", summary.Title);
        Assert.Equal(Tone.Bad, summary.Tone);
        Assert.EndsWith("and 2 more.", summary.Detail, StringComparison.Ordinal);
        Assert.Equal(5, ExpiryView.Combine([], items, [], Now).Count);
    }

    private static CertificateCheck Check(string host, CertificateState state, int? days) => new(host, state, days, null, $"{host}: {state}");

    private static AppStatus App(params CertificateCheck[] certificates) =>
        Inv.Compute(null, Inv.Host("h1", Inv.Snapshot(Inv.Container("photos")))).Single() with { Certificates = certificates };
}
