using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.DataProtection;
using MudBlazor;

namespace Rigging.Web.Framing;

/// <summary>How the browser's guard (wwwroot/js/framed-guard.js) let a click through.</summary>
public enum GuardPass
{
    /// <summary>It could see that nothing covered the frame.</summary>
    Seen = 0,

    /// <summary>It couldn't, and asked for a new second factor first.</summary>
    Confirmed = 1,

    /// <summary>It couldn't, and the click itself sends a second factor: it counts once that code is right.</summary>
    WithCode = 2,
}

/// <summary>
/// Dock protocol §12.2, a live page's side of it: one per circuit. In a frame the browser's guard checks each click on a
/// sensitive control and reports the ones that pass, naming the action, just before the click arrives. The handler takes
/// that report (<see cref="Take"/>) and only then may the services behind it change anything
/// (<see cref="FramedSubmit.Demand"/>). No report, no change: a guard that didn't run counts as failed, and so does a
/// control nobody guarded. A page the browser loaded at the top level needs none.
/// </summary>
internal sealed class FramedSubmits(ISnackbar snackbar, TimeProvider time)
{
    /// <summary>The action of a confirmation dialog's answer (Components/Parts/ConfirmDialogs.cs).</summary>
    public const string Dialog = "confirm";

    public const string Refused = "Rigging couldn't check that click, so nothing happened. Reload the page, or open Rigging in its own tab.";

    // The report is sent just before the click it's for, so it is never old when it's taken.
    private static readonly TimeSpan ReportLifetime = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ConfirmLifetime = TimeSpan.FromSeconds(30);

    private (string Action, GuardPass Pass, DateTimeOffset At)? _report;
    private (string Action, DateTimeOffset At)? _confirmed;

    /// <summary>Whether the browser said it loaded this page at the top level. Unknown counts as framed.</summary>
    public bool TopLevel { get; set; }

    /// <summary>
    /// Whether the browser can report what covers the frame (IntersectionObserver v2). Where it can't, or hasn't said,
    /// every framed submit needs a second factor given for that submit, whatever was confirmed before.
    /// </summary>
    public bool Sees { get; set; }

    /// <summary>
    /// A second factor was just asked for and given for one submit of <paramref name="action"/>. Call this only for a
    /// confirm made now, for this: never because an earlier one is still fresh, or because step-up is off.
    /// </summary>
    public void ConfirmedAnew(string action) => _confirmed = (action, time.GetUtcNow());

    /// <summary>The guard passed a click. Only the latest report counts.</summary>
    public void Report(string action, GuardPass pass)
    {
        var now = time.GetUtcNow();
        if (pass == GuardPass.Seen && !Sees)
        {
            _report = null;
            return;
        }

        if (pass == GuardPass.Confirmed)
        {
            var confirmed = _confirmed is { } c && c.Action == action && now - c.At < ConfirmLifetime;
            _confirmed = null;
            if (!confirmed)
            {
                _report = null;
                return;
            }
        }

        _report = (action, pass, now);
    }

    /// <summary>
    /// Whether the click being handled may do <paramref name="action"/>. A report counts for one click, of the action it
    /// named; taking it lets the services behind this handler change things.
    /// </summary>
    public bool Take(string action)
    {
        var report = _report;
        _report = null;
        if (TopLevel)
        {
            return true;
        }

        if (report is { } r && r.Action == action && time.GetUtcNow() - r.At < ReportLifetime)
        {
            FramedSubmit.Pass(needsCode: r.Pass == GuardPass.WithCode, anew: r.Pass == GuardPass.Confirmed);
            return true;
        }

        snackbar.Add(Refused, Severity.Error);
        return false;
    }

    /// <summary>Runs a sensitive action when <see cref="Take"/> allows it.</summary>
    public Task RunAsync(string action, Func<Task> run) => Take(action) ? run() : Task.CompletedTask;

    /// <summary>Runs a sensitive action when <see cref="Take"/> allows it.</summary>
    public void Run(string action, Action run)
    {
        if (Take(action))
        {
            run();
        }
    }
}

/// <summary>A change asked for by a live page whose click the guard didn't pass.</summary>
public sealed class FramedSubmitRefusedException() : InvalidOperationException(FramedSubmits.Refused);

/// <summary>
/// The check in front of what a live page can change: the services that save sensitive things call
/// <see cref="Demand"/>, and so does every agent operation that changes something. Outside a live page (the API, the
/// command line, background work, a plain request) there is no frame and nothing to check here.
/// </summary>
internal static class FramedSubmit
{
    private sealed class Flow(FramedSubmits page)
    {
        public FramedSubmits Page => page;
        public bool Passed { get; set; }
        public bool NeedsCode { get; set; }
        public bool Anew { get; set; }
    }

    // One for each thing a circuit handles. It flows into what a handler awaits and starts.
    private static readonly AsyncLocal<Flow?> Current = new();

    public static void Enter(FramedSubmits page) => Current.Value = new Flow(page);

    public static void Leave() => Current.Value = null;

    public static void Pass(bool needsCode, bool anew = false)
    {
        if (Current.Value is { } flow)
        {
            (flow.Passed, flow.NeedsCode, flow.Anew) = (!needsCode, needsCode, anew);
        }
    }

    /// <summary>A new second factor was given for the click being handled, and no change has counted it yet.</summary>
    public static bool Anew => Current.Value is { Passed: true, Anew: true };

    /// <summary>Counts it, once, as the confirm for this click's change (Auth/StepUp.cs).</summary>
    public static bool TakeAnew()
    {
        if (!Anew)
        {
            return false;
        }

        Current.Value!.Anew = false;
        return true;
    }

    /// <summary>The second factor sent with the click being handled was right.</summary>
    public static void CodeConfirmed()
    {
        if (Current.Value is { NeedsCode: true } flow)
        {
            (flow.Passed, flow.NeedsCode) = (true, false);
        }
    }

    /// <exception cref="FramedSubmitRefusedException">A live page not at the top level, and no passed click behind this.</exception>
    public static void Demand()
    {
        if (Current.Value is { Passed: false, Page.TopLevel: false })
        {
            throw new FramedSubmitRefusedException();
        }
    }
}

/// <summary>Marks everything a circuit handles as that page's, so <see cref="FramedSubmit.Demand"/> checks it.</summary>
internal sealed class FramedSubmitCircuitHandler(IServiceProvider circuit) : CircuitHandler
{
    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(Func<CircuitInboundActivityContext, Task> next) =>
        async context =>
        {
            // Asked for here, not up front: its snackbar needs the circuit's navigation, which a handler is made before.
            FramedSubmit.Enter(circuit.GetRequiredService<FramedSubmits>());
            try
            {
                await next(context);
            }
            finally
            {
                FramedSubmit.Leave();
            }
        };
}

/// <summary>
/// The same for the plain HTML forms a framable page posts: each form carries a token the guard fills in when it passes
/// the click, good for that one post. A post the browser says came from the top level needs none.
/// </summary>
internal sealed class FramedPostTokens(IDataProtectionProvider protection, TimeProvider time)
{
    public const string Field = "rg_guard";
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(12);

    private readonly IDataProtector _protector = protection.CreateProtector("Rigging.FramedPost");
    private readonly ConcurrentDictionary<string, long> _used = new(StringComparer.Ordinal);

    public string Issue(string action) =>
        _protector.Protect($"{action}|{Convert.ToHexString(RandomNumberGenerator.GetBytes(16))}|{(time.GetUtcNow() + Lifetime).Ticks}");

    /// <summary>Whether this post may do <paramref name="action"/>.</summary>
    public async Task<bool> AllowsAsync(HttpRequest request, string action)
    {
        if (request.Headers["Sec-Fetch-Dest"] == "document")
        {
            return true;
        }

        if (!request.HasFormContentType)
        {
            return false;
        }

        string value = (await request.ReadFormAsync())[Field].ToString();
        if (value.Length == 0)
        {
            return false;
        }

        try
        {
            var parts = _protector.Unprotect(value).Split('|');
            var now = time.GetUtcNow().Ticks;
            foreach (var old in _used.Where(u => u.Value < now).Select(u => u.Key).ToList())
            {
                _used.TryRemove(old, out _);
            }

            return parts.Length == 3 && parts[0] == action && long.Parse(parts[2], System.Globalization.CultureInfo.InvariantCulture) > now &&
                _used.TryAdd(parts[1], now + Lifetime.Ticks);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
