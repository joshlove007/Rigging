using System.Runtime.ExceptionServices;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Rendering;
using MudBlazor;
using Rigging.Web.Framing;

namespace Rigging.Web.Components.Parts;

/// <summary>
/// A change the server refused because no click the framed guard passed was behind it
/// (<see cref="FramedSubmitRefusedException"/>) shows its message and leaves the page as it is, rather than ending the
/// live connection. Every other error goes on as if this weren't here.
/// </summary>
public sealed class FramedRefusalBoundary : ErrorBoundaryBase
{
    [Inject]
    private ISnackbar Snackbar { get; set; } = default!;

    protected override Task OnErrorAsync(Exception exception)
    {
        if (exception is not FramedSubmitRefusedException)
        {
            ExceptionDispatchInfo.Throw(exception);
        }

        Snackbar.Add(exception.Message, Severity.Error);

        // Nothing to recover from, and the base gives up after a hundred errors it thinks are still standing.
        Recover();
        return Task.CompletedTask;
    }

    // Always the page: the only error that stays here changed nothing, so there's nothing to take away.
    protected override void BuildRenderTree(RenderTreeBuilder builder) => builder.AddContent(0, ChildContent);
}
