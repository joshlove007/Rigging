using Microsoft.AspNetCore.Components;
using Rigging.Web.Status;

namespace Rigging.Web.Components.Parts;

/// <summary>
/// A page showing the status report: the last one at once, a fresh one as soon as it's worked out, and newer ones while
/// the page is open. A failed round keeps the last good report and says so; never the exception's text.
/// </summary>
public abstract class ReportPage : ComponentBase, IDisposable
{
    private readonly CancellationTokenSource _cts = new();

    [Inject]
    protected StatusService Status { get; set; } = default!;

    protected StatusReport? Report { get; private set; }

    protected string? Error { get; private set; }

    protected bool Refreshing { get; private set; }

    /// <summary>True until the first fresh report (or failure) is in.</summary>
    protected bool Loading { get; private set; } = true;

    protected CancellationToken Closed => _cts.Token;

    protected override async Task OnInitializedAsync()
    {
        Report = Status.Latest;
        if (Report is not null)
        {
            // What's shown while a fresh report is worked out needs the same lookups.
            await OnReportAsync();
        }

        await LoadAsync(Status.GetAsync);
        Loading = false;
    }

    protected override void OnAfterRender(bool firstRender)
    {
        if (firstRender)
        {
            _ = KeepFreshAsync(Closed);
        }
    }

    /// <summary>Called after each report, for pages that load more alongside it.</summary>
    protected virtual Task OnReportAsync() => Task.CompletedTask;

    protected async Task RefreshAsync()
    {
        Refreshing = true;
        try
        {
            await LoadAsync(Status.RefreshAsync);
        }
        finally
        {
            Refreshing = false;
        }
    }

    private async Task LoadAsync(Func<CancellationToken, Task<StatusReport>> load)
    {
        try
        {
            Report = await load(Closed);
            Error = null;
            await OnReportAsync();
        }
        catch (OperationCanceledException) when (Closed.IsCancellationRequested)
        {
            // The page closed while the status was worked out.
        }
        catch (Exception)
        {
            Error = "Rigging couldn't work out the status just now. It tries again every minute, or use Refresh.";
            Report ??= Status.Latest;
        }
    }

    private async Task KeepFreshAsync(CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(StatusService.Interval);
            while (await timer.WaitForNextTickAsync(ct))
            {
                await InvokeAsync(async () =>
                {
                    await LoadAsync(Status.GetAsync);
                    StateHasChanged();
                });
            }
        }
        catch (OperationCanceledException)
        {
            // The page closed.
        }
    }

    public void Dispose()
    {
        // Cancelled, not disposed: work still finishing after the page closed reads the token.
        _cts.Cancel();
        GC.SuppressFinalize(this);
    }
}
