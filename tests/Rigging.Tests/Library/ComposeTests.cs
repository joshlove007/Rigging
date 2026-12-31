using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent.Alerts;
using Rigging.Agent.Jobs;
using Rigging.Agent.Library;
using Rigging.Contracts;
using Rigging.Tests.Engine;
using Rigging.Web.Library;

namespace Rigging.Tests.Library;

public sealed class ComposeTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ComposeVerdict Check(
        string yaml, string env = "", IReadOnlyList<string>? folders = null, IReadOnlyList<ContainerInfo>? containers = null,
        Func<string, FolderState>? folder = null)
    {
        var (document, problem) = ComposeYaml.ToDocument(yaml);
        Assert.Null(problem);
        return ComposePolicy.Check("app", document!, env, folders ?? [], containers ?? [],
            folder ?? (path => folders?.Contains(path) == true ? FolderState.HasFiles : FolderState.Unseen));
    }

    private static string Service(string settings) =>
        "services:\n  web:\n    image: nginx:1.27\n" + string.Concat(settings.Split('\n').Select(l => "    " + l + "\n"));

    private static IEnumerable<string> Refused(ComposeVerdict verdict) => verdict.Findings.Where(f => f.Refused).Select(f => f.Text);

    [Fact]
    public void A_plain_app_is_written_again_from_what_was_checked()
    {
        var verdict = Check("""
            x-log: &log { driver: json-file, options: { max-size: 10m } }
            x-base: &base { restart: unless-stopped, logging: *log }
            services:
              web:
                <<: *base
                image: nginx:1.27
                ports: ["8080:80"]
                volumes: [data:/data]
                depends_on: [db]
              db:
                <<: *base
                image: postgres:17
                environment:
                  POSTGRES_PASSWORD: ${DB_PASSWORD}
                  POSTGRES_USER: ${DB_USER:-app}
                healthcheck: { test: [CMD, pg_isready], interval: 10s, retries: 5 }
            volumes:
              data:
            """, "DB_PASSWORD=hu$nter2 and more\nUNUSED=x\n".Replace("hu$nter2 and more", "'hu$nter2 and more'", StringComparison.Ordinal));

        Assert.Empty(Refused(verdict));
        var compose = ComposeWriter.Write(verdict.Rendered!.Model);
        Assert.Contains("POSTGRES_PASSWORD: \"${RIGGING_ENV_DB_PASSWORD}\"", compose, StringComparison.Ordinal);
        Assert.Contains("POSTGRES_USER: \"app\"", compose, StringComparison.Ordinal);
        Assert.Contains("com.getarcaneapp.arcane.updater: \"false\"", compose, StringComparison.Ordinal);
        Assert.Contains("max-size: \"10m\"", compose, StringComparison.Ordinal);
        Assert.DoesNotContain("nter2", compose, StringComparison.Ordinal);
        Assert.DoesNotContain("x-base", compose, StringComparison.Ordinal);
        Assert.Equal("RIGGING_ENV_DB_PASSWORD='hu$nter2 and more'\n", DotEnv.Write(verdict.Rendered.Env));
        Assert.Contains(verdict.Findings, f => !f.Refused && f.Text.Contains("8080:80", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("privileged: true", "privileged")]
    [InlineData("privileged: \"${P:-true}\"", "privileged")]
    [InlineData("network_mode: host", "network_mode")]
    [InlineData("network_mode: ${MODE:-host}", "network_mode")]
    [InlineData("network_mode: container:vaultwarden", "network_mode")]
    [InlineData("network_mode: bridge", "shared network")]
    [InlineData("pid: host", "pid")]
    [InlineData("cap_add: [SYS_ADMIN]", "cap_add")]
    [InlineData("devices: [/dev/sda:/dev/sda]", "devices")]
    [InlineData("security_opt: [seccomp:unconfined]", "security_opt")]
    [InlineData("volumes: [/var/run/docker.sock:/var/run/docker.sock]", "Docker")]
    [InlineData("volumes: [\"/:/host:ro\"]", "Docker")]
    [InlineData("volumes: [/etc:/host]", "no folder")]
    [InlineData("volumes: [../other:/data]", "full path")]
    [InlineData("volumes: [./:/data]", "sub-folder")]
    [InlineData("volumes: [./compose.yaml:/data]", "sub-folder")]
    [InlineData("volumes: [./data/../..:/data]", "sub-folder")]
    [InlineData("volumes: [{type: bind, source: /etc, target: /x}]", "no folder")]
    [InlineData("volumes: [\"other:/data\"]", "isn't listed")]
    [InlineData("volumes_from: [vaultwarden]", "volumes_from")]
    [InlineData("build: .", "build")]
    [InlineData("extends: {file: x.yml, service: y}", "extends")]
    [InlineData("secrets: [shadow]", "secrets")]
    [InlineData("use_api_socket: true", "Docker socket")]
    [InlineData("post_start: [{command: x, privileged: true}]", "post_start")]
    [InlineData("deploy: {resources: {reservations: {devices: [{capabilities: [gpu]}]}}}", "deploy")]
    [InlineData("env_file: /etc/shadow", "env_file")]
    [InlineData("environment: [HOME]", "has no value")]
    [InlineData("environment: {X: \"${NOT_SET}\"}", "isn't in your .env")]
    [InlineData("environment: {X: \"${A:-${B}}\"}", "variable")]
    [InlineData("labels: [com.docker.compose.project=vaultwarden]", "label")]
    [InlineData("something_new: true", "doesn't know")]
    public void Anything_that_reaches_the_host_or_another_app_is_refused(string setting, string said)
    {
        var verdict = Check(Service(setting));

        Assert.Null(verdict.Rendered);
        Assert.Contains(Refused(verdict), t => t.Contains(said, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("include: [other.yml]")]
    [InlineData("secrets: {s: {file: /etc/shadow}}")]
    [InlineData("volumes: {v: {external: true}}")]
    [InlineData("volumes: {v: {name: vw-data}}")]
    [InlineData("volumes: {v: {driver_opts: {type: ext4, device: /dev/sda1}}}")]
    [InlineData("networks: {n: {external: true}}")]
    [InlineData("networks: {n: {name: homeport}}")]
    public void Other_apps_volumes_and_networks_are_out_of_reach(string extra) =>
        Assert.Null(Check(Service("restart: always") + extra).Rendered);

    [Fact]
    public void A_folder_must_be_the_apps_own_inside_an_allowed_one()
    {
        string[] folders = ["/path/to/docker"];
        var inside = Service("volumes: [\"${DIR}/config:/config\"]");
        const string env = "DIR=/path/to/docker/app";

        var fine = Check(inside, env, folders);
        Assert.Empty(Refused(fine));
        Assert.Contains("\"/path/to/docker/app/config:/config\"", ComposeWriter.Write(fine.Rendered!.Model), StringComparison.Ordinal);
        Assert.DoesNotContain("/path/to/docker/app", JsonSerializer.Serialize(fine.Services), StringComparison.Ordinal);

        Assert.Null(Check(Service("volumes: [/path/to/docker/vaultwarden:/data]"), folders: folders).Rendered);
        Assert.Null(Check(Service("volumes: [/path/to/docker:/data]"), folders: folders).Rendered);
        foreach (var state in (FolderState[])[FolderState.HasFiles, FolderState.Link])
        {
            Assert.Null(Check(inside, env, folders, folder: p => p == folders[0] ? FolderState.HasFiles : state).Rendered);
        }

        // A folder the agent can't see can't be checked for links.
        Assert.Contains(Refused(Check(inside, env, folders, folder: _ => FolderState.Unseen)), t => t.Contains("can't see", StringComparison.Ordinal));

        var other = FakeDocker.Container("files", "example/files") with
        {
            Mounts = [new MountInfo(MountKind.Bind, "/srv", "/path/to/docker/app/config", null, null, null, false)],
        };
        Assert.Contains(Refused(Check(inside, env, folders, [other])), t => t.Contains("already used by files", StringComparison.Ordinal));

        // A container that mounts the whole allowed folder, as the agent does, owns nothing in it.
        var agent = other with { Mounts = [new MountInfo(MountKind.Bind, "/path/to/docker", "/path/to/docker", null, null, null, true)] };
        Assert.Empty(Refused(Check(inside, env, folders, [agent])));
    }

    [Theory]
    [InlineData("/path/to/docker/app", "/path/to/docker/app/x")]
    [InlineData("/path/to/docker/app/x", "/path/to/docker/app/x/y/z")]
    [InlineData("./a", "./a/b")]
    public void A_folder_inside_one_an_app_can_write_is_refused(string outer, string inner)
    {
        // The first service could leave a link there for the second to be mounted through.
        string Two(string mode) => $"""
            services:
              first: {"{"} image: "nginx:1", volumes: ["{outer}:/o{mode}"] {"}"}
              second: {"{"} image: "nginx:1", volumes: ["{inner}:/i"], depends_on: [first] {"}"}
            """;

        Assert.Contains(Refused(Check(Two(""), folders: ["/path/to/docker"])), t => t.Contains("inside another folder", StringComparison.Ordinal));
        Assert.Empty(Refused(Check(Two(":ro"), folders: ["/path/to/docker"])));
    }

    [Fact]
    public void Only_empty_folders_count_as_empty()
    {
        var root = Directory.CreateTempSubdirectory("rg-compose-");
        try
        {
            Assert.Equal(FolderState.Unseen, LibraryInstaller.Look(Path.Combine(root.FullName, "none")));
            root.CreateSubdirectory("config");
            Assert.Equal(FolderState.Empty, LibraryInstaller.Look(root.FullName));
            File.WriteAllText(Path.Combine(root.FullName, "config", ".secret"), "x");
            Assert.Equal(FolderState.HasFiles, LibraryInstaller.Look(root.FullName));
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("cloudflare/cloudflared:2026.1.0", true)]
    [InlineData("docker.io/tailscale/tailscale", true)]
    [InlineData("ngrok/ngrok:3", true)]
    [InlineData("ghcr.io/fatedier/frpc:v0.61.0", true)]
    [InlineData("jpillora/chisel@sha256:0000000000000000000000000000000000000000000000000000000000000000", true)]
    [InlineData("fosrl/newt", true)]
    [InlineData("netbirdio/netbird:latest", true)]
    [InlineData("${IMAGE:-erisamoe/cloudflared}", true)]
    [InlineData("nginx:1.27", false)]
    [InlineData("example/newton:1", false)]
    public void Tunnel_and_remote_access_clients_are_known_by_their_image(string image, bool opensWayIn)
    {
        var verdict = Check($"services:\n  web:\n    image: \"{image}\"\n");

        Assert.Equal(opensWayIn, verdict.OpensWayIn);
        Assert.Equal(opensWayIn, verdict.Findings.Any(f => f.Text.Contains("from the internet", StringComparison.Ordinal)));
    }

    [Fact]
    public void A_taken_port_is_refused_and_messages_never_quote_the_env()
    {
        var other = FakeDocker.Container("proxy", "nginx", ports: [new PortBinding("0.0.0.0", 9443, 443, "tcp")]);
        var verdict = Check(
            "services:\n  web:\n    image: ${REGISTRY}/x:1\n    ports: [\"${PORT}:443\"]\n",
            "PORT=9443\nREGISTRY=BAD VALUE", containers: [other]);

        Assert.Contains(Refused(verdict), t => t.Contains("already used", StringComparison.Ordinal));
        var all = JsonSerializer.Serialize(verdict.Findings) + JsonSerializer.Serialize(verdict.Services);
        Assert.DoesNotContain("BAD VALUE", all, StringComparison.Ordinal);
        Assert.DoesNotContain("9443:", all, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("A='x", "A")]
    [InlineData("A=$HOME", "A")]
    [InlineData("A=\"${B}\"", "A")]
    [InlineData("A=\"a\\nb\"", "A")]
    [InlineData("A=trailing\\", "A")]
    [InlineData("just words", "line 1")]
    public void An_env_line_Compose_could_read_differently_is_refused_without_its_value(string line, string names)
    {
        var problems = new List<string>();
        Assert.Empty(DotEnv.Parse(line, problems));
        Assert.Contains(names, Assert.Single(problems), StringComparison.Ordinal);
    }

    [Fact]
    public void Env_files_are_read_as_Compose_reads_them()
    {
        var problems = new List<string>();
        var env = DotEnv.Parse("# note\nexport A=1 # c\nB='it''s'\nC=\"say \\\"hi\\\" $$\"\nD='p$ss\\w'\nE=\n", problems);

        Assert.Equal("1", env["A"]);
        Assert.Equal("p$ss\\w", env["D"]);
        Assert.Equal("", env["E"]);
        Assert.False(env.ContainsKey("B"));
        Assert.False(env.ContainsKey("C"));
    }

    [Fact]
    public void YAML_tricks_are_stopped_before_the_agent_sees_them()
    {
        var bomb = "a: &a [x,x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n"
            + "d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]";
        Assert.Contains("too large", ComposeYaml.ToDocument(bomb).Problem, StringComparison.Ordinal);
        Assert.Contains("nested", ComposeYaml.ToDocument("a: " + new string('[', 5000) + new string(']', 5000)).Problem, StringComparison.Ordinal);
        Assert.NotNull(ComposeYaml.ToDocument("a: &a [*a]").Problem);
        Assert.NotNull(ComposeYaml.ToDocument("a: 1\n---\nb: 2").Problem);
        Assert.NotNull(ComposeYaml.ToDocument("a: 1\na: 2").Problem);
        Assert.NotNull(ComposeYaml.ToDocument("a: !reset []").Problem);
        Assert.NotNull(ComposeYaml.ToDocument("{{ not yaml").Problem);
        Assert.NotNull(ComposeYaml.ToDocument("").Problem);
    }

    [Fact]
    public async Task A_deploy_sends_the_checked_file_and_only_the_variables_it_uses()
    {
        var arcane = new FakeArcane();
        var log = new StringWriter();
        using var jobs = new AgentJobs(TextWriter.Synchronized(log), TimeProvider.System);
        var docker = new FakeDocker
        {
            Containers = () => arcane.Requests.Count < 2 ? [] : [FakeDocker.Container("app-web-1", "nginx:1.27", "app")],
        };
        var alerts = new List<AgentAlert>();
        var source = new ComposeSource(
            ComposeYaml.ToDocument(Service("environment: {TOKEN: \"${TOKEN}\"}\nvolumes: [data:/data]") + "volumes: {data: {}}").Document!,
            "TOKEN=s3cret-value\nOTHER=unused-value\n");
        using var installer = new LibraryInstaller(() => new ArcaneSettings("http://arcane.test:3552", null, ApiKey: arcane.ApiKey),
            () => docker, arcane, jobs, TextWriter.Synchronized(log))
        {
            VerifyDelay = TimeSpan.Zero,
            Unseal = box => box == "box" ? JsonSerializer.Serialize(source) : throw new System.Security.Cryptography.CryptographicException(),
            Alert = alerts.Add,
        };

        var check = await installer.CheckAsync(new("app", "box"), Ct);
        Assert.NotNull(check!.Plan);
        Assert.Empty(arcane.Requests);
        Assert.Equal(LibraryStates.Refused, (await installer.ComposeAsync(new("app", "box", "sha256:00"), Ct))!.State);
        Assert.Empty(arcane.Requests);

        arcane.Stream = """{"status":"pulling s3cret-value"}""" + "\n" + """{"done":true}""" + "\n";
        var started = await installer.ComposeAsync(new("app", "box", check.Plan), Ct);
        await jobs.WaitAsync(started!.Code!, TimeSpan.FromSeconds(10), Ct);

        Assert.Equal(LibraryStates.Running, installer.Request(new(Code: started.Code))!.State);
        var created = arcane.Requests[0].Body;
        Assert.Contains("RIGGING_ENV_TOKEN=\\u0027s3cret-value\\u0027", created, StringComparison.Ordinal);
        Assert.DoesNotContain("unused-value", created, StringComparison.Ordinal);
        Assert.Matches("app_data_[0-9a-f]{6}", created);
        Assert.Contains("nginx:1.27", Assert.Single(alerts).Text, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cret-value", log + alerts[0].Text + JsonSerializer.Serialize(check), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("services:\n  web:\n    image: nginx:1\n", "default")]
    [InlineData("services:\n  web:\n    image: nginx:1\n    networks: [default, stack_default]\n  db:\n    image: nginx:1\nnetworks:\n  stack_default:\n", "default stack_default")]
    [InlineData("services:\n  web:\n    image: nginx:1\n    networks: {proxy: {aliases: [db]}}\nnetworks:\n  proxy: {internal: true}\n", "proxy")]
    public async Task Every_network_is_a_new_one_of_the_apps_own(string yaml, string networks)
    {
        var arcane = new FakeArcane();
        using var jobs = new AgentJobs(TextWriter.Null, TimeProvider.System);
        var docker = new FakeDocker
        {
            Containers = () => arcane.Requests.Count < 2 ? [] : [FakeDocker.Container("media-web-1", "nginx:1", "media")],
        };
        var source = new ComposeSource(ComposeYaml.ToDocument(yaml).Document!, "");
        using var installer = new LibraryInstaller(() => new ArcaneSettings("http://arcane.test:3552", null, ApiKey: arcane.ApiKey),
            () => docker, arcane, jobs, TextWriter.Null)
        {
            VerifyDelay = TimeSpan.Zero,
            Unseal = _ => JsonSerializer.Serialize(source),
        };

        var check = await installer.CheckAsync(new("media", "box"), Ct);
        Assert.Equal(check!.Plan, (await installer.CheckAsync(new("media", "box"), Ct))!.Plan);
        var started = await installer.ComposeAsync(new("media", "box", check.Plan), Ct);
        await jobs.WaitAsync(started!.Code!, TimeSpan.FromSeconds(10), Ct);

        var sent = JsonElement.Parse(Regex.Match(arcane.Requests[0].Body, @"\{""name"".*\}").Value);
        var names = Regex.Matches(sent.GetProperty("composeContent").GetString()!, @"name: ""media_(\w+)_[0-9a-f]{6}""")
            .Select(m => m.Groups[1].Value).Order(StringComparer.Ordinal);
        Assert.Equal(networks, string.Join(' ', names));
    }

    [Fact]
    public async Task A_way_in_is_never_opened_where_no_alert_could_say_so()
    {
        var arcane = new FakeArcane();
        using var jobs = new AgentJobs(TextWriter.Null, TimeProvider.System);
        var source = new ComposeSource(ComposeYaml.ToDocument("services:\n  web:\n    image: cloudflare/cloudflared:1\n").Document!, "");
        using var installer = new LibraryInstaller(() => new ArcaneSettings("http://arcane.test:3552", null, ApiKey: arcane.ApiKey),
            () => new FakeDocker(), arcane, jobs, TextWriter.Null)
        {
            Unseal = _ => JsonSerializer.Serialize(source),
        };

        var check = await installer.CheckAsync(new("way", "box"), Ct);
        Assert.Contains("alerts first", check!.Message, StringComparison.Ordinal);
        var refused = await installer.ComposeAsync(new("way", "box", check.Plan), Ct);
        Assert.Equal(LibraryStates.Refused, refused!.State);
        Assert.Contains("alerts first", refused.Message, StringComparison.Ordinal);
        Assert.Empty(arcane.Requests);
    }

    [Fact]
    public void Arcanes_copy_of_the_env_is_hidden_when_shown() =>
        Assert.Equal("RIGGING_ENV_TZ=" + SettingValue.Masked + "\nTZ=Europe/Paris\n",
            ComposePolicy.HideVariables("RIGGING_ENV_TZ='abc'\nTZ=Europe/Paris\n"));
}
