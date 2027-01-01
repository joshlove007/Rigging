using System.Diagnostics;

namespace Rigging.Tests.UiPages;

/// <summary>
/// wwwroot/js/signed-out.js, the framed "You're signed out" page, run in Node with a small stand-in for the browser.
/// Skipped where Node isn't installed.
/// </summary>
public class SignedOutScriptTests
{
    // /wire redirects signed in too (to /rig), so it can't be what tells whether the person has signed in.
    private const string Steps = """
        const fs = require('fs');
        const vm = require('vm');
        const assert = require('assert');
        const dir = process.argv[2];

        const flush = () => new Promise(resolve => setImmediate(resolve));

        (async () => {
          let signedIn = false;
          const asked = [];
          const loaded = [];
          const listeners = {};
          const back = { href: 'https://nas.example.com/wire?app=blog' };
          vm.runInNewContext(fs.readFileSync(`${dir}/signed-out.js`, 'utf8'), {
            document: {
              visibilityState: 'visible',
              getElementById: id => (assert.strictEqual(id, 'rg-carry-on'), back),
              querySelector: () => null,
              addEventListener: (type, handler) => { listeners[type] = handler; },
            },
            window: { addEventListener: () => {} },
            location: { replace: url => loaded.push(url) },
            fetch: async (url, options) => {
              asked.push(url);
              assert.strictEqual(options.redirect, 'manual');
              // Any redirect comes back not ok: the sign-in one, and the old address's own.
              return { ok: signedIn && url === '/' };
            },
            setInterval, clearInterval, Date,
          });

          await listeners.visibilitychange();
          await flush();
          assert.deepStrictEqual(loaded, []);

          signedIn = true;
          await listeners.visibilitychange();
          await flush();
          assert.deepStrictEqual(asked, ['/', '/']);
          assert.deepStrictEqual(loaded, [back.href]);
          console.log('passed');
        })().catch(e => { console.error(e); process.exit(1); });
        """;

    [Fact]
    public async Task A_sign_in_elsewhere_loads_the_page_asked_for_even_when_that_page_redirects()
    {
        var node = (Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(directory => Path.Combine(directory, OperatingSystem.IsWindows() ? "node.exe" : "node"))
            .FirstOrDefault(File.Exists);
        Assert.SkipWhen(node is null, "Node isn't installed.");
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Rigging.slnx")))
        {
            root = root.Parent;
        }

        var scripts = Path.Combine(root!.FullName, "src", "Rigging.Web", "wwwroot", "js");
        using var process = Process.Start(new ProcessStartInfo(node!, ["-", scripts])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new System.Text.UTF8Encoding(false),
        })!;
        await process.StandardInput.WriteAsync(Steps);
        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var errors = process.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        limit.CancelAfter(TimeSpan.FromMinutes(1));
        try
        {
            await process.WaitForExitAsync(limit.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw;
        }

        Assert.True(process.ExitCode == 0, await errors + await output);
        Assert.Contains("passed", await output, StringComparison.Ordinal);
    }
}
