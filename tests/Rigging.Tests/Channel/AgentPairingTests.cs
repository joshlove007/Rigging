using System.Net;
using System.Net.Http.Json;
using Rigging.Agent.Channel;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Tests.Channel;

public sealed class AgentPairingTests : IDisposable
{
    private readonly string _root = Directory.CreateDirectory(
        Path.Combine(Path.GetTempPath(), "rigging-tests", Guid.NewGuid().ToString("N"))).FullName;

    public void Dispose()
    {
        foreach (var path in Directory.EnumerateFileSystemEntries(_root, "*", SearchOption.AllDirectories))
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }

        Directory.Delete(_root, recursive: true);
    }

    [Theory]
    [InlineData("state-is-a-file")]
    [InlineData("journal-is-a-file")]
    public async Task An_unusable_state_folder_stops_pairing_before_the_code_is_sent(string problem)
    {
        var folder = Path.Combine(_root, "state");
        if (problem == "state-is-a-file")
        {
            await File.WriteAllTextAsync(folder, "", TestContext.Current.CancellationToken);
        }
        else
        {
            Directory.CreateDirectory(folder);
            await File.WriteAllTextAsync(Path.Combine(folder, "journal"), "", TestContext.Current.CancellationToken);
        }

        var (exit, output, controlPlane) = await PairAsync(new AgentState(folder));

        Assert.Equal(1, exit);
        Assert.Equal(0, controlPlane.Calls);
        Assert.Contains(Path.GetFullPath(folder), output, StringComparison.Ordinal);
        Assert.Contains("The code wasn't sent", output, StringComparison.Ordinal);
        if (problem == "journal-is-a-file" && !OperatingSystem.IsWindows())
        {
            // On Unix the entry check names the problem before any write is tried.
            Assert.Contains("it's a file where a folder belongs", output, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains($"sudo install -d -o {AgentState.CurrentUid()} -m 700", output, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_read_only_state_folder_stops_pairing_before_the_code_is_sent()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows() || AgentState.CurrentUid() == "0", "Needs Unix permissions and a user that isn't root.");
        var folder = Directory.CreateDirectory(Path.Combine(_root, "state")).FullName;
        if (!OperatingSystem.IsWindows())
        {
            // Read-only for the owner but open to everyone else: tightening keeps the owner's bits, so it's still refused.
            File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserExecute | GroupAndOther);
        }

        var (exit, output, controlPlane) = await PairAsync(new AgentState(folder));

        Assert.Equal(1, exit);
        Assert.Equal(0, controlPlane.Calls);
        Assert.Contains(folder, output, StringComparison.Ordinal);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserExecute, File.GetUnixFileMode(folder));
        }
    }

    [Fact]
    public async Task An_open_state_folder_is_closed_to_other_users_before_the_code_is_sent()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Needs Unix permissions.");
        var state = new AgentState(Path.Combine(_root, "state"));
        var journal = Path.GetDirectoryName(state.PairingJournalPath)!;
        Directory.CreateDirectory(journal);
        var open = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | GroupAndOther;
        var ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        UnixFileMode? atRequest = null;
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(state.Directory, open);
            File.SetUnixFileMode(journal, open);
        }

        var (exit, _, _) = await PairAsync(state, new FakeControlPlane
        {
            OnRequest = () => atRequest = OperatingSystem.IsWindows() ? null : File.GetUnixFileMode(state.Directory),
        });

        Assert.Equal(0, exit);
        Assert.Equal(ownerOnly, atRequest);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(ownerOnly, File.GetUnixFileMode(state.Directory));
            Assert.Equal(ownerOnly, File.GetUnixFileMode(journal));
        }
    }

    [Fact]
    public async Task An_open_state_folder_the_agent_cannot_restrict_stops_pair_and_run()
    {
        // /tmp is open to everyone and owned by root, so a user that isn't root can't take those permissions away.
        Assert.SkipUnless(OperatingSystem.IsLinux() && AgentState.CurrentUid() != "0" && Directory.Exists("/tmp"),
            "Needs Linux and a user that isn't root.");
        var state = new AgentState("/tmp");

        var (exit, output, controlPlane) = await PairAsync(state);

        Assert.Equal(1, exit);
        Assert.Equal(0, controlPlane.Calls);
        Assert.Contains("/tmp can't be trusted: it's owned by uid 0, not this agent", output, StringComparison.Ordinal);
        Assert.Contains("The code wasn't sent", output, StringComparison.Ordinal);
        Assert.NotNull(state.Tighten());
        Assert.Equal(1, await ChannelCommands.RunAsync(["--state", "/tmp"]));
    }

    [Theory]
    [InlineData("pairing.json")]
    [InlineData("agent.key")]
    [InlineData("agent-sealing.key")]
    [InlineData("journal/pairing.log")]
    [InlineData("pair.lock")]
    [InlineData("secret-store.key")]
    [InlineData("secrets/store.json")]
    public async Task A_link_planted_in_the_state_folder_stops_pair_and_run(string entry)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Needs Unix links and permissions.");
        var state = new AgentState(Path.Combine(_root, "state"));
        Directory.CreateDirectory(Path.GetDirectoryName(state.PairingJournalPath)!);
        var target = Path.Combine(_root, "attacker.json");
        await File.WriteAllTextAsync(target, "attacker", TestContext.Current.CancellationToken);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(state.Directory, entry))!);
        File.CreateSymbolicLink(Path.Combine(state.Directory, entry), target);

        var (exit, output, controlPlane) = await PairAsync(state);

        Assert.Equal(1, exit);
        Assert.Equal(0, controlPlane.Calls);
        Assert.Contains("a symbolic link", output, StringComparison.Ordinal);
        Assert.Contains("sudo chown -R", output, StringComparison.Ordinal);
        Assert.Equal(1, await ChannelCommands.RunAsync(["--state", state.Directory]));
        Assert.Equal("attacker", await File.ReadAllTextAsync(target, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_linked_journal_folder_is_refused_and_not_followed()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Needs Unix links and permissions.");
        var state = new AgentState(Path.Combine(_root, "state"));
        state.Create();
        var elsewhere = Directory.CreateDirectory(Path.Combine(_root, "elsewhere")).FullName;
        var open = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | GroupAndOther;
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(elsewhere, open);
        }

        Directory.CreateSymbolicLink(Path.GetDirectoryName(state.PairingJournalPath)!, elsewhere);

        var (exit, output, controlPlane) = await PairAsync(state);

        Assert.Equal(1, exit);
        Assert.Equal(0, controlPlane.Calls);
        Assert.Contains("a symbolic link", output, StringComparison.Ordinal);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(open, File.GetUnixFileMode(elsewhere));
        }
    }

    [Fact]
    public async Task A_key_writable_by_others_stops_pair_and_run()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Needs Unix permissions.");
        var state = new AgentState(Path.Combine(_root, "state"));
        state.Create();
        await File.WriteAllTextAsync(state.SigningKeyPath, "key", TestContext.Current.CancellationToken);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(state.SigningKeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupWrite);
        }

        var (exit, output, controlPlane) = await PairAsync(state);

        Assert.Equal(1, exit);
        Assert.Equal(0, controlPlane.Calls);
        Assert.Contains("writable by group or others", output, StringComparison.Ordinal);
        Assert.Equal(1, await ChannelCommands.RunAsync(["--state", state.Directory]));
    }

    [Fact]
    public async Task An_entry_owned_by_another_user_is_refused()
    {
        // Only root can give a file to another user, so this runs where the tests run as root.
        Assert.SkipUnless(OperatingSystem.IsLinux() && AgentState.CurrentUid() == "0", "Needs Linux as root.");
        var state = new AgentState(Path.Combine(_root, "state"));
        state.Create();
        await File.WriteAllTextAsync(state.PairingPath, "{}", TestContext.Current.CancellationToken);
        Assert.Equal(0, chown(state.PairingPath, 4321, 4321));

        Assert.Contains("owned by uid 4321, not this agent (uid 0)", state.CheckEntries(), StringComparison.Ordinal);
        Assert.Equal(1, await ChannelCommands.RunAsync(["--state", state.Directory]));
    }

    [Fact]
    public async Task A_state_folder_owned_by_another_user_is_refused_and_left_alone()
    {
        // Running as root, a folder that belongs to someone else is theirs to fill; it's refused, not chmodded.
        Assert.SkipUnless(OperatingSystem.IsLinux() && AgentState.CurrentUid() == "0", "Needs Linux as root.");
        var folder = Directory.CreateDirectory(Path.Combine(_root, "state")).FullName;
        var open = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | GroupAndOther;
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(folder, open);
        }

        Assert.Equal(0, chown(folder, 4321, 4321));

        var (exit, output, controlPlane) = await PairAsync(new AgentState(folder));

        Assert.Equal(1, exit);
        Assert.Equal(0, controlPlane.Calls);
        Assert.Contains($"{folder} can't be trusted: it's owned by uid 4321, not this agent (uid 0)", output, StringComparison.Ordinal);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(open, File.GetUnixFileMode(folder));
        }

        Assert.Equal(1, await ChannelCommands.RunAsync(["--state", folder]));
    }

    [Fact]
    public async Task A_linked_state_folder_is_refused()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Needs Unix links.");
        var real = Directory.CreateDirectory(Path.Combine(_root, "real")).FullName;
        var link = Path.Combine(_root, "state");
        Directory.CreateSymbolicLink(link, real);

        var (exit, output, controlPlane) = await PairAsync(new AgentState(link));

        Assert.Equal(1, exit);
        Assert.Equal(0, controlPlane.Calls);
        Assert.Contains($"{link} can't be trusted: it's a symbolic link", output, StringComparison.Ordinal);
        Assert.Equal(1, await ChannelCommands.RunAsync(["--state", link]));
    }

    [Fact]
    public void The_journal_is_never_appended_through_a_link()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Needs Linux.");
        var state = new AgentState(Path.Combine(_root, "state"));
        Directory.CreateDirectory(Path.GetDirectoryName(state.PairingJournalPath)!);
        var target = Path.Combine(_root, "target.log");
        File.WriteAllText(target, "");
        File.CreateSymbolicLink(state.PairingJournalPath, target);

        Assert.Throws<IOException>(() => state.AppendJournal("entry"));
        Assert.Throws<IOException>(() => UnixFiles.AppendNoFollow(state.PairingJournalPath).Dispose());
        Assert.Equal("", File.ReadAllText(target));

        // A real journal file is appended to as before.
        File.Delete(state.PairingJournalPath);
        state.AppendJournal("one");
        state.AppendJournal("two");
        Assert.Equal("one\ntwo\n", File.ReadAllText(state.PairingJournalPath));
    }

    [Theory]
    [InlineData(System.Runtime.InteropServices.Architecture.Arm64, 0x8000)]
    [InlineData(System.Runtime.InteropServices.Architecture.Arm, 0x8000)]
    [InlineData(System.Runtime.InteropServices.Architecture.X64, 0x20000)]
    [InlineData(System.Runtime.InteropServices.Architecture.X86, 0x20000)]
    public void No_follow_uses_the_value_for_each_architecture(System.Runtime.InteropServices.Architecture architecture, int flag) =>
        Assert.Equal(flag, UnixFiles.NoFollowFlag(architecture));

    [Theory]
    [InlineData(System.Runtime.InteropServices.Architecture.RiscV64)]
    [InlineData(System.Runtime.InteropServices.Architecture.LoongArch64)]
    [InlineData(System.Runtime.InteropServices.Architecture.S390x)]
    public void No_follow_refuses_an_unknown_architecture(System.Runtime.InteropServices.Architecture architecture) =>
        Assert.Throws<PlatformNotSupportedException>(() => UnixFiles.NoFollowFlag(architecture));

    [System.Runtime.InteropServices.DllImport("libc", SetLastError = true)]
    [System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.SafeDirectories)]
    private static extern int chown(
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPUTF8Str)] string path, uint owner, uint group);

    private const UnixFileMode GroupAndOther =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
        | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    [Fact]
    public async Task A_save_that_fails_after_the_code_is_used_leaves_the_previous_state()
    {
        var state = new AgentState(Path.Combine(_root, "state"));
        state.Create();
        await File.WriteAllTextAsync(state.SigningKeyPath, "old key", TestContext.Current.CancellationToken);
        await File.WriteAllTextAsync(state.SealingKeyPath, "old sealing key", TestContext.Current.CancellationToken);

        // pairing.json is the last file replaced; a folder appearing in its place once the code is on its way (after
        // the checks, which would refuse it) makes that step fail.
        var (exit, output, controlPlane) = await PairAsync(
            state, new FakeControlPlane { OnRequest = () => Directory.CreateDirectory(state.PairingPath) });

        Assert.Equal(1, exit);
        Assert.Equal(1, controlPlane.Calls);
        Assert.Contains("Nothing in", output, StringComparison.Ordinal);
        Assert.Equal("old key", await File.ReadAllTextAsync(state.SigningKeyPath, TestContext.Current.CancellationToken));
        Assert.Equal("old sealing key", await File.ReadAllTextAsync(state.SealingKeyPath, TestContext.Current.CancellationToken));
        Assert.Equal(
            ["agent-sealing.key", "agent.key", "journal", "pair.lock", "pairing.json"],
            Directory.EnumerateFileSystemEntries(state.Directory).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(state.Directory, "journal")));
    }

    [Fact]
    public async Task A_bad_answer_after_the_code_is_used_changes_nothing()
    {
        var state = new AgentState(Path.Combine(_root, "state"));
        state.Create();
        await File.WriteAllTextAsync(state.SigningKeyPath, "old key", TestContext.Current.CancellationToken);

        var (exit, _, controlPlane) = await PairAsync(state, new FakeControlPlane { WrongFingerprint = true });

        Assert.Equal(1, exit);
        Assert.Equal(1, controlPlane.Calls);
        Assert.Equal("old key", await File.ReadAllTextAsync(state.SigningKeyPath, TestContext.Current.CancellationToken));
        Assert.False(File.Exists(state.PairingPath));
        Assert.False(File.Exists(state.SealingKeyPath));
    }

    [Fact]
    public async Task A_good_pairing_replaces_everything_and_leaves_no_temp_files()
    {
        var state = new AgentState(Path.Combine(_root, "state"));
        state.Create();
        await File.WriteAllTextAsync(state.SigningKeyPath, "old key", TestContext.Current.CancellationToken);

        var (exit, _, _) = await PairAsync(state);

        Assert.Equal(0, exit);
        Assert.Equal("h1", state.ReadPairing()!.HostId);
        using var key = state.LoadSigningKey();
        Assert.DoesNotContain(Directory.EnumerateFiles(state.Directory), f => Path.GetFileName(f).StartsWith('.'));
    }

    [Fact]
    public async Task A_timeout_is_a_normal_failure_that_says_the_code_may_be_used()
    {
        var state = new AgentState(Path.Combine(_root, "state"));
        state.Create();
        await File.WriteAllTextAsync(state.SigningKeyPath, "old key", TestContext.Current.CancellationToken);

        var (exit, output, controlPlane) = await PairAsync(
            state, new FakeControlPlane { Hang = true }, timeout: TimeSpan.FromMilliseconds(200));

        Assert.Equal(1, exit);
        Assert.Equal(1, controlPlane.Calls);
        Assert.Contains("didn't answer in time", output, StringComparison.Ordinal);
        Assert.Contains("may or may not have been used", output, StringComparison.Ordinal);
        Assert.Equal("old key", await File.ReadAllTextAsync(state.SigningKeyPath, TestContext.Current.CancellationToken));
        Assert.False(File.Exists(state.PairingPath));
    }

    [Fact]
    public async Task Cancelling_while_waiting_for_Rigging_leaves_the_state_untouched()
    {
        var state = new AgentState(Path.Combine(_root, "state"));
        state.Create();
        await File.WriteAllTextAsync(state.SigningKeyPath, "old key", TestContext.Current.CancellationToken);
        var controlPlane = new FakeControlPlane { Hang = true };
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        var pairing = PairAsync(state, controlPlane, ct: stop.Token);
        await controlPlane.Entered.Task.WaitAsync(TestContext.Current.CancellationToken);
        await stop.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pairing);
        Assert.Equal("old key", await File.ReadAllTextAsync(state.SigningKeyPath, TestContext.Current.CancellationToken));
        Assert.False(File.Exists(state.PairingPath));
        Assert.False(File.Exists(state.SealingKeyPath));
        Assert.DoesNotContain(Directory.EnumerateFiles(state.Directory), f => Path.GetFileName(f).StartsWith('.'));
    }

    [Theory]
    [InlineData(307, "https://user:pw-canary@evil.example:8443/agent/v1/pair?token=canary", "https://evil.example:8443")]
    [InlineData(308, "http://evil.example/canary#canary", "http://evil.example")]
    [InlineData(307, "/elsewhere?canary=1", "https://rigging.example.com")]
    public async Task A_redirect_is_refused_and_shows_only_its_origin(int status, string location, string origin)
    {
        var state = new AgentState(Path.Combine(_root, "state"));

        var (exit, output, controlPlane) = await PairAsync(
            state, new FakeControlPlane { Redirect = ((HttpStatusCode)status, location) });

        Assert.Equal(1, exit);
        Assert.Equal(1, controlPlane.Calls);
        Assert.Contains($"Rigging answered with a redirect to {origin}; use the final address in --url.", output, StringComparison.Ordinal);
        Assert.DoesNotContain("canary", output, StringComparison.Ordinal);
        Assert.DoesNotContain("K7QX", output, StringComparison.Ordinal);
        Assert.False(File.Exists(state.SigningKeyPath));
        Assert.False(File.Exists(state.PairingPath));

        // The client pair uses never follows a redirect itself, so the code can't be resent before this check.
        using var handler = AgentPairing.CreateHandler();
        Assert.False(handler.AllowAutoRedirect);
    }

    [Fact]
    public async Task A_second_pair_on_the_same_folder_waits_its_turn_without_sending_the_code()
    {
        var state = new AgentState(Path.Combine(_root, "state"));
        state.Create();
        var (held, problem) = state.TryLock();
        Assert.Null(problem);

        using (held)
        {
            var (exit, output, controlPlane) = await PairAsync(state);

            Assert.Equal(1, exit);
            Assert.Equal(0, controlPlane.Calls);
            Assert.Contains("Another rigging-agent pair is probably running", output, StringComparison.Ordinal);
            Assert.Contains("The code wasn't sent", output, StringComparison.Ordinal);
        }

        // Once the other run is done, pairing goes ahead.
        var (again, _, _) = await PairAsync(state);
        Assert.Equal(0, again);
    }

    [Fact]
    public async Task Old_copies_that_cannot_be_removed_are_left_with_the_new_files_in_place()
    {
        var state = new AgentState(Path.Combine(_root, "state"));
        state.Create();
        await File.WriteAllTextAsync(state.SigningKeyPath, "old key", TestContext.Current.CancellationToken);

        var leftovers = AgentState.ReplaceAll(
            [(state.SigningKeyPath, "new key")], TestContext.Current.CancellationToken,
            deleteBackup: _ => throw new IOException("busy"));

        Assert.Equal("new key", await File.ReadAllTextAsync(state.SigningKeyPath, TestContext.Current.CancellationToken));
        var leftover = Assert.Single(leftovers);
        Assert.Equal("old key", await File.ReadAllTextAsync(leftover, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task An_unreadable_old_pairing_stops_pair_before_the_code_is_sent()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows() || AgentState.CurrentUid() == "0", "Needs Unix permissions and a user that isn't root.");
        var state = new AgentState(Path.Combine(_root, "state"));
        state.Create();
        await File.WriteAllTextAsync(state.PairingPath, "{}", TestContext.Current.CancellationToken);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(state.PairingPath, UnixFileMode.UserWrite);
        }

        var (exit, output, controlPlane) = await PairAsync(state);

        Assert.Equal(1, exit);
        Assert.Equal(0, controlPlane.Calls);
        Assert.Contains($"Can't read the existing pairing in {state.PairingPath}", output, StringComparison.Ordinal);
        Assert.Contains("The code wasn't sent", output, StringComparison.Ordinal);
    }

    private static async Task<(int Exit, string Output, FakeControlPlane ControlPlane)> PairAsync(
        AgentState state, FakeControlPlane? controlPlane = null, TimeSpan? timeout = null, CancellationToken? ct = null)
    {
        controlPlane ??= new FakeControlPlane();
        using var http = new HttpClient(controlPlane);
        if (timeout is { } limit)
        {
            http.Timeout = limit;
        }

        using var output = new StringWriter();
        var exit = await AgentPairing.PairAsync(http, new Uri("https://rigging.example.com"), "7KQ2-K7QX-M2PD", state,
            TimeProvider.System, output, ct ?? TestContext.Current.CancellationToken);
        return (exit, output.ToString(), controlPlane);
    }

    /// <summary>Answers a pairing request the way the control plane does, without a network.</summary>
    private sealed class FakeControlPlane : HttpMessageHandler
    {
        public int Calls { get; private set; }

        public bool WrongFingerprint { get; init; }

        /// <summary>Never answers, like a control plane that's stuck or unreachable behind a proxy.</summary>
        public bool Hang { get; init; }

        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Called when the request arrives, before answering.</summary>
        public Action? OnRequest { get; init; }

        /// <summary>Answers with this redirect instead.</summary>
        public (HttpStatusCode Status, string Location)? Redirect { get; init; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            OnRequest?.Invoke();
            Entered.TrySetResult();
            if (Hang)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            if (Redirect is { } redirect)
            {
                var response = new HttpResponseMessage(redirect.Status);
                response.Headers.Location = new Uri(redirect.Location, UriKind.RelativeOrAbsolute);
                return response;
            }

            var pair = await request.Content!.ReadFromJsonAsync<PairRequest>(RiggingJson.Options, cancellationToken);
            using var key = SigningKey.Create();
            var fingerprint = WrongFingerprint
                ? "wrong words"
                : Fingerprint.Compute(key.PublicKey, pair!.AgentSigningKey, pair.AgentSealingKey, "h1");
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new PairResponse("h1", key.PublicKey, fingerprint), options: RiggingJson.Options),
            };
        }
    }
}
