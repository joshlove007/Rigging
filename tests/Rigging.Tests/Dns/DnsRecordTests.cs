using System.Text.Json;
using Rigging.Agent.Dns;
using Rigging.Agent.Settings;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;

namespace Rigging.Tests.Dns;

public sealed class DnsRecordTests : IDisposable
{
    private const string Zone = "lab.example.com";

    private readonly string _state = Directory.CreateTempSubdirectory("rigging-dns-").FullName;
    private readonly FakeAzure _azure = new();
    private readonly Dictionary<string, string> _env;
    private readonly AgentSettings _settings;
    private readonly DnsRecords _dns;

    public DnsRecordTests()
    {
        var secret = Path.Combine(_state, "secret");
        File.WriteAllText(secret, "s3cret\n");
        _env = new(StringComparer.Ordinal)
        {
            ["RIGGING_DNS_TENANT_ID"] = "tenant",
            ["RIGGING_DNS_SUBSCRIPTION_ID"] = Guid.NewGuid().ToString(),
            ["RIGGING_DNS_RESOURCE_GROUP"] = "dns-rg",
            ["RIGGING_DNS_ZONE"] = Zone,
            ["RIGGING_DNS_CLIENT_ID"] = Guid.NewGuid().ToString(),
            ["RIGGING_DNS_CLIENT_SECRET_FILE"] = secret,
            ["RIGGING_DNS_TTL"] = "300",
        };
        _settings = new AgentSettings(_state, name => _env.GetValueOrDefault(name));
        _dns = new DnsRecords(_settings, _state, _azure, new ManualTime());
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _dns.Dispose();
        Directory.Delete(_state, recursive: true);
    }

    [Fact]
    public async Task A_record_is_written_at_once_listed_as_Riggings_and_can_be_deleted()
    {
        var made = await _dns.UpsertAsync(new("photos", "edge.example.com"), Ct);

        Assert.Equal(DnsStates.Applied, made.State);
        Assert.Equal("edge.example.com", _azure.Cname("photos"));
        var listed = Assert.Single((await _dns.ListAsync(Ct)).Records);
        Assert.Equal((DnsRecordOwner.Rigging, "photos"), (listed.Owner, listed.Name));
        Assert.Equal(DnsStates.Unchanged, (await _dns.UpsertAsync(new("photos", "edge.example.com"), Ct)).State);

        // Changing to an address swaps Rigging's CNAME for an A record.
        Assert.Equal(DnsStates.Applied, (await _dns.UpsertAsync(new("photos." + Zone, "203.0.113.7"), Ct)).State);
        Assert.Equal(["A/photos"], _azure.Records.Keys);

        Assert.Equal(DnsStates.Applied, (await _dns.DeleteAsync(new("photos", "A"), Ct)).State);
        Assert.Empty(_azure.Records);

        // A listed multi-label name is deleted by its full name.
        await _dns.UpsertAsync(new($"a.b.{Zone}", "edge.example.com"), Ct);
        var nested = Assert.Single((await _dns.ListAsync(Ct)).Records);
        Assert.Equal(DnsStates.Applied, (await _dns.DeleteAsync(new(nested.FullName, "CNAME"), Ct)).State);
        Assert.Empty(_azure.Records);
    }

    [Theory]
    [InlineData("photos.other.com")]
    [InlineData("lab.example.com")]
    [InlineData("*")]
    [InlineData("_acme-challenge.photos.lab.example.com")]
    [InlineData("a/../b")]
    public async Task A_name_outside_the_zone_or_reserved_is_refused(string name)
    {
        Assert.Equal(DnsStates.Refused, (await _dns.UpsertAsync(new(name, "edge.example.com"), Ct)).State);
        Assert.Equal(DnsStates.Refused, (await _dns.DeleteAsync(new(name, "CNAME"), Ct)).State);
        Assert.Equal(0, _azure.Calls);
    }

    [Fact]
    public async Task A_record_Rigging_did_not_write_is_neither_overwritten_nor_deleted()
    {
        _azure.Add("CNAME/photos", "someone-else.example.com");
        Assert.Equal(DnsStates.Refused, (await _dns.UpsertAsync(new("photos", "edge.example.com"), Ct)).State);
        Assert.Equal(DnsStates.Refused, (await _dns.UpsertAsync(new("photos", "203.0.113.7"), Ct)).State);
        Assert.Equal(DnsStates.Refused, (await _dns.DeleteAsync(new("photos", "CNAME"), Ct)).State);

        // Rigging's own record edited by hand is left alone too.
        await _dns.UpsertAsync(new("music", "edge.example.com"), Ct);
        _azure.Records["CNAME/music"].Properties["CNAMERecord"]!["cname"] = "moved.example.com";
        Assert.Equal(DnsStates.Refused, (await _dns.DeleteAsync(new("music", "CNAME"), Ct)).State);
        Assert.Equal(DnsRecordOwner.RiggingChangedElsewhere,
            (await _dns.ListAsync(Ct)).Records.Single(r => r.Name == "music").Owner);
        Assert.Equal(2, _azure.Records.Count);
    }

    [Fact]
    public async Task A_write_Azure_doesnt_confirm_is_unknown_rather_than_refused()
    {
        await _dns.UpsertAsync(new("music", "edge.example.com"), Ct);
        _azure.LoseAnswers = true;

        Assert.Equal(DnsStates.Unknown, (await _dns.UpsertAsync(new("photos", "edge.example.com"), Ct)).State);
        // The A record lands, so putting the CNAME back fails; it's still unknown.
        Assert.Equal(DnsStates.Unknown, (await _dns.UpsertAsync(new("music", "203.0.113.7"), Ct)).State);
    }

    [Fact]
    public async Task A_record_written_by_an_approved_plan_of_an_older_agent_stays_Riggings()
    {
        _azure.Add("CNAME/old", "edge.example.com");
        _azure.Records["CNAME/old"].Properties["metadata"] = new System.Text.Json.Nodes.JsonObject { ["rigging"] = "ABCD-1234" };
        Directory.CreateDirectory(Path.Combine(_state, "plans"));
        File.WriteAllText(Path.Combine(_state, "plans", "ABCD-1234.json"), JsonSerializer.Serialize(new
        {
            state = "applied",
            payload = new { zone = Zone, name = "old", type = "CNAME", target = "edge.example.com", ttl = 60 },
        }, RiggingJson.Options));

        Assert.Equal(DnsStates.Applied, (await _dns.DeleteAsync(new("old", "CNAME"), Ct)).State);
    }

    [Fact]
    public async Task Saved_settings_win_over_the_environment_and_secrets_are_masked()
    {
        _settings.SaveDns(new(Zone: "home.example.org."), "typed-secret", clearSecret: false);

        var (effective, view) = _settings.Dns();
        Assert.Equal("home.example.org", effective!.Zone);
        Assert.Equal((SettingSource.Ui, "home.example.org"), (view.Zone.Source, view.Zone.Value));
        Assert.Equal(SettingSource.Environment, view.TenantId.Source);
        Assert.Equal((SettingValue.Masked, SettingSource.Ui), (view.ClientSecret.Value, view.ClientSecret.Source));
        Assert.DoesNotContain("typed-secret", JsonSerializer.Serialize(view, RiggingJson.Options), StringComparison.Ordinal);
        Assert.DoesNotContain("typed-secret", effective.ToString(), StringComparison.Ordinal);

        await _dns.UpsertAsync(new("x", "edge.example.com"), Ct);
        Assert.Equal("typed-secret", _azure.Secrets[^1]);

        // Clearing the field and the secret goes back to the environment.
        _settings.SaveDns(new(), null, clearSecret: true);
        Assert.Equal((Zone, SettingSource.Environment), (_settings.Dns().View.Zone.Value, _settings.Dns().View.Zone.Source));
        Assert.Equal(SettingSource.Environment, _settings.Dns().View.ClientSecret.Source);
    }

    [Fact]
    public void An_Arcane_key_only_goes_to_the_address_it_was_entered_for()
    {
        _settings.SaveArcane(new("http://arcane.test:3552"), "the-key", clearKey: false);
        Assert.True(_settings.Arcane().View.Configured);

        _settings.SaveArcane(new("http://evil.test:3552"), null, clearKey: false);

        var (settings, view) = _settings.Arcane();
        Assert.False(view.Configured);
        Assert.Null(settings.ReadApiKey());
        Assert.False(_settings.Arcane(new("http://other.test"), null).View.Configured);

        // An environment key without an environment address goes nowhere the UI chooses.
        _env["RIGGING_ARCANE_API_KEY_FILE"] = Path.Combine(_state, "secret");
        Assert.Null(_settings.Arcane(new("http://evil.test"), null).Settings.ReadApiKey());
    }

    [Fact]
    public void A_sealed_secret_opens_only_with_the_agents_key_for_that_host_and_section()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        using var key = System.Security.Cryptography.X25519DiffieHellman.GenerateKey();
        var box = SealedSecrets.Seal(Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()), "s3cret",
            SettingsArgs.SecretContext("h1", SettingsSections.Dns));

        Assert.DoesNotContain("s3cret", box, StringComparison.Ordinal);
        Assert.Equal("s3cret", SealedSecrets.Open(key.ExportPkcs8PrivateKeyPem(), box, "h1|dns"));
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(
            () => SealedSecrets.Open(key.ExportPkcs8PrivateKeyPem(), box, "h1|arcane"));
    }
}
