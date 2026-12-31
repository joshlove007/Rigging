using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent.Alerts;
using Rigging.Agent.Jobs;
using Rigging.Agent.Library;
using Rigging.Agent.Secrets;
using Rigging.Contracts;
using Rigging.Tests.Engine;
using Rigging.Web.Library;

namespace Rigging.Tests.Library;

public sealed class TunnelTests
{
    private static readonly string Token = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"a":"account","t":"tunnel","s":"c2VjcmV0"}"""));

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void A_token_is_found_in_what_Cloudflare_shows()
    {
        Assert.Equal(Token, TunnelRules.ReadToken(Token));
        Assert.Equal(Token, TunnelRules.ReadToken($"  sudo cloudflared service install {Token}\n"));
        Assert.Equal(Token, TunnelRules.ReadToken($"docker run cloudflare/cloudflared:latest tunnel run --token={Token}"));
        Assert.Null(TunnelRules.ReadToken(""));
        Assert.Null(TunnelRules.ReadToken("not-a-token"));
        Assert.Null(TunnelRules.ReadToken(Convert.ToBase64String("{\"a\":1}"u8)));
    }

    [Fact]
    public void The_connector_is_pinned_and_passes_the_checks_a_pasted_file_gets()
    {
        var compose = TunnelRules.Compose("tunnel");
        Assert.Matches("image: cloudflare/cloudflared:[0-9.]+@sha256:[0-9a-f]{64}\n", compose);

        const string Network = "    name: \"tunnel_default_${RIGGING_NETWORK_SUFFIX}\"\n";
        Assert.Contains($"\nnetworks:\n  default:\n{Network}", compose, StringComparison.Ordinal);

        var (document, problem) = ComposeYaml.ToDocument(compose
            .Replace("    labels:\n      com.getarcaneapp.arcane.updater: \"false\"\n", "", StringComparison.Ordinal)
            .Replace(Network, "", StringComparison.Ordinal));
        Assert.Null(problem);
        var verdict = ComposePolicy.Check("tunnel", document!, "RIGGING_ENV_TUNNEL_TOKEN=x\n", [], [], _ => FolderState.Unseen);
        Assert.DoesNotContain(verdict.Findings, f => f.Refused);
        // The same file pasted by hand is told what a tunnel is.
        Assert.Contains(verdict.Findings, f => f.Text.Contains("from the internet", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_token_goes_only_to_Arcanes_env()
    {
        var arcane = new FakeArcane();
        var log = new StringWriter();
        using var jobs = new AgentJobs(TextWriter.Synchronized(log), TimeProvider.System);
        var docker = new FakeDocker
        {
            Containers = () => arcane.Requests.Count < 2 ? [] : [FakeDocker.Container("tunnel-cloudflared-1", "cloudflare/cloudflared", "tunnel")],
        };
        var alertsWork = false;
        var alerts = new List<AgentAlert>();
        using var installer = new LibraryInstaller(() => new ArcaneSettings("http://arcane.test:3552", null, ApiKey: arcane.ApiKey),
            () => docker, arcane, jobs, TextWriter.Synchronized(log))
        {
            VerifyDelay = TimeSpan.Zero,
            UnsealTunnel = box => box == "box" ? Token : throw new CryptographicException(),
            Alert = alerts.Add,
            AlertsWorking = () => alertsWork,
        };

        // With nowhere to send the warning, nothing is opened.
        var silent = await installer.TunnelAsync(new("tunnel", "box"), Ct);
        Assert.Equal(LibraryStates.Refused, silent!.State);
        Assert.Contains("alerts first", silent.Message, StringComparison.Ordinal);
        Assert.Empty(arcane.Requests);
        alertsWork = true;

        Assert.Equal(LibraryStates.Refused, (await installer.TunnelAsync(new("tunnel", "other"), Ct))!.State);
        Assert.Empty(arcane.Requests);

        arcane.Stream = """{"done":true}""" + "\n";
        var started = await installer.TunnelAsync(new("tunnel", "box"), Ct);
        await jobs.WaitAsync(started!.Code!, TimeSpan.FromSeconds(10), Ct);

        Assert.Equal(LibraryStates.Running, installer.Request(new(Code: started.Code))!.State);
        Assert.Contains("RIGGING_ENV_TUNNEL_TOKEN=", arcane.Requests[0].Body, StringComparison.Ordinal);
        var sent = JsonElement.Parse(Regex.Match(arcane.Requests[0].Body, @"\{""name"".*\}").Value);
        Assert.Matches("RIGGING_NETWORK_SUFFIX='[0-9a-f]{6}'", sent.GetProperty("envContent").GetString());
        Assert.DoesNotContain(Token, log + Assert.Single(alerts).Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Copies_an_earlier_agent_kept_are_removed_and_nothing_else()
    {
        var state = Directory.CreateTempSubdirectory("rigging-tunnel-").FullName;
        try
        {
            var store = new SecretStore(state, TimeProvider.System);
            store.ChangeReserved(new Dictionary<string, SecretPut?>
            {
                ["rigging/tunnel/tunnel"] = new(SecretKinds.Token, Token, []),
                ["rigging/registry-hmac"] = new(SecretKinds.Other, "key", []),
            });
            store.Put("connections/tunnel/token", new(SecretKinds.Token, "other", []));

            LibraryInstaller.DropTunnelTokens(store);

            Assert.Equal(["connections/tunnel/token", "rigging/registry-hmac"], store.List().Select(s => s.Name).Order(StringComparer.Ordinal));
        }
        finally
        {
            Directory.Delete(state, recursive: true);
        }
    }
}
