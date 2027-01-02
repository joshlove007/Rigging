using Rigging.Agent.Stacks;
using Rigging.Contracts;

namespace Rigging.Tests.Stacks;

public sealed class ComposeRedactorTests
{
    // Every value that must not come out has "Canary" in it.
    private const string File = """
        # admin password: CanaryComment1
        x-common: &common
          TZ: Europe/CanaryZone
          DB_PASSWORD: CanaryAnchor9
        services:
          web:
            image: ghcr.io/example/web:1.2@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
            environment:
              <<: *common
              API_URL: http://CanaryHost:8080
              MODE: ${MODE}
              FALLBACK: ${MISSING:-CanaryDefault}
              ESCAPED: $$CanaryDollar
              EMPTY: ""
              FROM_SHELL:
              "QUOTED_KEY": 'CanaryQuoted'
              BLOCK: |
                CanaryBlockLine
                CanaryBlockLine2
              DATABASE_URL: postgres://app:CanaryInUrl7@db/app
            command: ["server", "--password", "CanaryFlag"]
            entrypoint: /bin/run --connect postgres://app:CanaryEntry@db
            healthcheck:
              test: ["CMD", "curl", "-u", "admin:CanaryHealth", "http://localhost/"]
              interval: 30s
            labels:
              traefik.http.middlewares.a.basicauth.users: "admin:CanaryHash"
              com.example.title: Web
            ports:
              - "8080:80"
            volumes:
              - /path/to/web:/data
          worker:
            image: example/worker
            environment:
              - PLAIN=CanaryList
              - PASSTHROUGH
              - TOKEN_FILE=/run/secrets/token
            build: { context: ./worker, args: { NPM_TOKEN: CanaryBuildArg } }
            command: sh -c "echo CanaryInUrl7 > /tmp/x"
          flow: {image: example/flow, environment: {A: CanaryFlowMap}}
          list: {image: example/list, environment: [B=CanaryFlowList]}
        volumes:
          share:
            driver_opts:
              type: cifs
              o: "addr=192.168.1.10,username=me,password=CanaryCifs"
        configs:
          settings:
            content: |
              key = CanaryInline
        secrets:
          db:
            file: ./db_password.txt
        """;

    [Fact]
    public void Every_literal_value_and_recognisable_secret_is_blanked_and_the_rest_stays()
    {
        var made = ComposeRedactor.Redact(File);
        Assert.NotNull(made);
        Assert.DoesNotContain("Canary", made, StringComparison.Ordinal);
        foreach (var kept in new[]
        {
            "ghcr.io/example/web:1.2@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "TZ:",
            "DB_PASSWORD:", "API_URL:", "MODE: \"${MODE}\"", "FALLBACK: \"${MISSING}\"", "FROM_SHELL:", "- PASSTHROUGH", "\"8080:80\"",
            "- /path/to/web:/data", "com.example.title: Web", "interval: 30s", "file: ./db_password.txt", "type: cifs", "NPM_TOKEN:",
            "\"PLAIN=${RIGGING_BLANKED:?", "\"TOKEN_FILE=${RIGGING_BLANKED:?",
        })
        {
            Assert.Contains(kept, made, StringComparison.Ordinal);
        }

        Assert.Contains(ComposeExport.Blank, made, StringComparison.Ordinal);
        Assert.DoesNotContain("x-common", made, StringComparison.Ordinal);
        // What's written reads back, and blanking it again changes nothing.
        Assert.Equal(made, ComposeRedactor.Redact(made));
    }

    [Fact]
    public void A_secret_from_the_env_file_is_blanked_wherever_else_it_turns_up()
    {
        var (names, secrets) = ComposeRedactor.Env("""
            # comment with CanaryComment
            DB_PASSWORD=CanaryFromEnv
            export PORT=8080
            PRIVATE_KEY="-----BEGIN KEY-----
            MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7=
            NOT_A_NAME=CanaryInsideQuotes
            -----END KEY-----"
            AFTER=1 # CanaryTrailing
            """);
        Assert.Equal(["DB_PASSWORD", "PORT", "PRIVATE_KEY", "AFTER"], names);

        var made = ComposeRedactor.Redact("""
            services:
              a:
                image: example/a
                command: run CanaryFromEnv
            """, secrets);
        Assert.NotNull(made);
        Assert.DoesNotContain("Canary", made, StringComparison.Ordinal);
    }

    [Fact]
    public void A_default_under_a_secret_sounding_name_goes_with_or_without_the_colon()
    {
        var made = ComposeRedactor.Redact("""
            services:
              a:
                image: example/a
                labels:
                  widget.password: ${HP-CanaryNoColon}
                  widget.key: ${HP:-CanaryColon}
                  widget.token: ${HP}
            """);
        Assert.DoesNotContain("Canary", made, StringComparison.Ordinal);
        Assert.Contains("widget.token: ${HP}", made!.Replace("\"", "", StringComparison.Ordinal), StringComparison.Ordinal);
    }

    [Fact]
    public void A_volume_or_network_with_a_secret_sounding_name_keeps_its_definition()
    {
        var made = ComposeRedactor.Redact("""
            volumes:
              keys:
                name: app_keys
            networks:
              authelia:
                name: authelia_net
            """);
        Assert.Contains("app_keys", made, StringComparison.Ordinal);
        Assert.Contains("authelia_net", made, StringComparison.Ordinal);
    }

    // A password that is also the app's own word, and a setting that only sounds secret, mustn't gut the file.
    [Fact]
    public void A_password_that_is_an_ordinary_word_leaves_names_folders_and_dependencies_alone()
    {
        var made = ComposeRedactor.Redact("""
            services:
              server:
                image: ghcr.io/goauthentik/server
                container_name: authentik-postgresql-client
                environment:
                  AUTHENTIK_POSTGRESQL__PASSWORD: postgresql
                  DATABASE_URL: postgres://app:postgres@postgresql/app
                  AUTH_PROVIDER: authelia
                  SESSION_HOST: authelia
                depends_on:
                  - postgresql
                  - authelia
                volumes:
                  - /path/to/postgres/data:/var/lib/postgresql/data
                  - /path/to/authelia:/config
                labels:
                  app.db: postgresql-main
              postgresql:
                image: postgres:16
                volumes:
                  - database:/var/lib/postgresql/data
            volumes:
              database:
            """);
        Assert.NotNull(made);
        foreach (var kept in new[]
        {
            "container_name: authentik-postgresql-client", "- postgresql\n", "- authelia\n", "- /path/to/postgres/data:/var/lib/postgresql/data",
            "- /path/to/authelia:/config", "- database:/var/lib/postgresql/data", "app.db: postgresql-main",
        })
        {
            Assert.Contains(kept, made.Replace("\"", "", StringComparison.Ordinal), StringComparison.Ordinal);
        }

        Assert.DoesNotContain("app:postgres@", made, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("DB_PASSWORD=\"CanarySup3rValue\" # the \"main\" one")]
    [InlineData("DB_PASSWORD='CanarySup3rValue' # it's this one")]
    [InlineData("DB_PASSWORD: CanarySup3rValue")]
    [InlineData("DB_PASSWORD: \"CanarySup3rValue\"")]
    public void A_secret_in_the_env_file_is_found_however_its_written(string line)
    {
        var (names, secrets) = ComposeRedactor.Env(line);
        Assert.Equal(["DB_PASSWORD"], names);
        var made = ComposeRedactor.Redact("""
            services:
              a:
                image: example/a
                command: run --conn CanarySup3rValue
            """, secrets);
        Assert.DoesNotContain("Canary", made, StringComparison.Ordinal);
    }

    [Fact]
    public void A_number_under_a_passwords_name_goes_and_a_setting_stays()
    {
        var made = ComposeRedactor.Redact("""
            services:
              a:
                image: example/a
                labels:
                  homepage.widget.password: 12345678
                  x.apikey: 1234567890
                  door.pin: 4821
                  session.token.ttl: 3600
                  password.min.length: 16
                  app.replicas: 3
                logging:
                  options: { splunk-token: 99887766, max-size: 10 }
            """);
        Assert.NotNull(made);
        foreach (var gone in new[] { "12345678", "1234567890", "4821", "99887766" })
        {
            Assert.DoesNotContain(gone, made, StringComparison.Ordinal);
        }

        foreach (var kept in new[] { "3600", "length: 16", "replicas: 3", "max-size: 10" })
        {
            Assert.Contains(kept, made, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void A_numeric_password_from_the_env_file_is_blanked_in_a_command()
    {
        var (_, secrets) = ComposeRedactor.Env("DB_PASSWORD=90817263\nTOKEN_EXPIRY=604800\n");
        Assert.Equal(["90817263"], secrets);
        var made = ComposeRedactor.Redact("""
            services:
              a:
                image: example/a
                command: run 90817263
            """, secrets);
        Assert.DoesNotContain("90817263", made, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("services: [unclosed")]
    [InlineData("a: 1\n---\nb: CanarySecondDocument")]
    [InlineData("services:\n  a: &x\n    b: *x")]
    [InlineData("a: &a [x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: [*d,*d,*d,*d,*d,*d,*d,*d,*d]")]
    [InlineData("services:\n  a:\n    environment:\n      A: one\n      A: two")]
    [InlineData("just words")]
    public void A_file_it_cant_be_sure_of_is_left_out(string file) => Assert.Null(ComposeRedactor.Redact(file));

    [Theory]
    [InlineData("command")]
    [InlineData("entrypoint")]
    [InlineData("environment")]
    public void A_lone_list_item_is_read_whole(string key)
    {
        var made = ComposeRedactor.Redact(
            $"services:\n  a:\n    {key}: [\"--password=quiet river Canary7\"]\n  b:\n    labels:\n      note: \"quiet river Canary7\"\n");

        Assert.DoesNotContain("Canary7", made, StringComparison.Ordinal);
    }

    [Fact]
    public void A_leading_byte_order_mark_reads_like_none()
    {
        const string Compose = "services:\n  web:\n    image: nginx\n    environment:\n      MODE: CanaryMode\n";
        var plain = ComposeRedactor.Redact(Compose);

        Assert.NotNull(plain);
        Assert.Equal(plain, ComposeRedactor.Redact("\uFEFF" + Compose));
    }

    [Fact]
    public void A_byte_order_mark_in_an_env_file_doesnt_hide_a_variable()
    {
        const string Env = "DB_PASSWORD=CanaryPassword1\nTZ=UTC\n";

        // At the start, and where the export joins one file after another.
        var (names, secrets) = ComposeRedactor.Env("\uFEFF" + Env + "\n\uFEFFAPI_TOKEN=CanaryToken22\n");

        Assert.Equal(["DB_PASSWORD", "TZ", "API_TOKEN"], names);
        Assert.Contains("CanaryPassword1", secrets);
        Assert.Contains("CanaryToken22", secrets);
    }

    [Fact]
    public void A_byte_order_mark_inside_a_quoted_value_stays_in_it()
    {
        var (_, secrets) = ComposeRedactor.Env("DB_PASSWORD='CanaryFirst1\n\uFEFFCanarySecond2'\n");

        Assert.Contains("CanaryFirst1\n\uFEFFCanarySecond2", secrets);
    }
}
