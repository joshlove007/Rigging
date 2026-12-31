using Rigging.Web.Components.Parts;
using Rigging.Web.Status;
using Rigging.Web.Wiring;

namespace Rigging.Tests.UiPages;

/// <summary>The suite's words (cohesion item 8, OwnWaters docs/glossary.md): access modes and status words.</summary>
public sealed class GlossaryWordsTests
{
    [Theory]
    [InlineData(WireAccess.SignIn, "Everyone signs in")]
    [InlineData(WireAccess.LanOpen, "No sign-in at home, sign-in from outside")]
    [InlineData(WireAccess.LanOnly, "Only from home, no sign-in")]
    [InlineData(WireAccess.Public, "Anyone on the internet, no sign-in")]
    public void Access_modes_use_the_glossary_names(string access, string name) => Assert.Equal(name, WireAccess.Name(access));

    [Fact]
    public void A_plan_line_names_the_mode_and_who_gets_in()
    {
        Assert.Equal("everyone signs in (who gets in: Admins only)", WireAccess.Describe(WireAccess.SignIn, 0));
        Assert.Equal("no sign-in at home, sign-in from outside (who gets in: group level 3 and above)", WireAccess.Describe(WireAccess.LanOpen, 3));
        Assert.Equal("anyone on the internet, no sign-in", WireAccess.Describe(WireAccess.Public, 3));
    }

    [Theory]
    [InlineData(DnsState.Resolves, Tone.Good, "OK", null)]
    [InlineData(DnsState.WrongIp, Tone.Bad, "Problem", "wrong address")]
    [InlineData(DnsState.DoesNotResolve, Tone.Bad, "Problem", "no record")]
    [InlineData(DnsState.NotChecked, Tone.Neutral, "—", "not checked")]
    public void DNS_checks_use_the_four_words_and_a_dash(DnsState state, Tone tone, string label, string? detail) =>
        Assert.Equal((tone, label, detail), AppFacts.Dns(state));

    [Fact]
    public void Certificates_use_the_four_words_and_an_amber_label_for_a_renewal_coming_up()
    {
        Assert.Equal((Tone.Good, "OK", "40 days left"), AppFacts.Certificate(new("a.example.com", CertificateState.Valid, 40, null, "")));
        Assert.Equal((Tone.Warn, "Expires soon", "1 day left"), AppFacts.Certificate(new("a.example.com", CertificateState.Expiring, 1, null, "")));
        Assert.Equal((Tone.Bad, "Problem", "wrong name"), AppFacts.Certificate(new("a.example.com", CertificateState.NameMismatch, null, null, "")));
        Assert.Equal((Tone.Neutral, "—", "not checked"), AppFacts.Certificate(null));
    }

    [Theory]
    [InlineData("running, healthy", "Running", "healthy")]
    [InlineData("running", "Running", null)]
    [InlineData("restarting", "Restarting", null)]
    [InlineData("exited", "Stopped", null)]
    [InlineData("finished", "Stopped", "finished")]
    [InlineData("paused", "Stopped", "paused")]
    public void Containers_use_running_stopped_and_restarting(string chip, string label, string? detail) =>
        Assert.Equal((label, detail), AppFacts.ContainerWords(chip));

    /// <summary>No page brings back a word the glossary replaced.</summary>
    [Fact]
    public void Pages_use_no_replaced_words()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Rigging.slnx")))
        {
            root = root.Parent;
        }

        Assert.NotNull(root);
        string[] replaced = ["Authenticator code", "authenticator code", "break-glass account", "Local (break-glass)", "\"Which group\"", "Saved, not checked", "\"Not working\""];
        var found = Directory.EnumerateFiles(Path.Combine(root.FullName, "src", "Rigging.Web"), "*.razor", SearchOption.AllDirectories)
            .SelectMany(f => replaced.Where(File.ReadAllText(f).Contains).Select(w => $"{Path.GetFileName(f)}: {w}"))
            .ToList();
        Assert.Empty(found);
    }
}
