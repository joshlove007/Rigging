using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Components;
using MudBlazor;
using Rigging.Web.Framing;

namespace Rigging.Web.Components.Parts;

/// <summary>
/// The yes-or-cancel questions the admin pages ask, one at a time per browser tab: a second click while one is open
/// (a double-click on Restart, say) gets no second dialog and counts as Cancel. Escape closes them, like Cancel. Their
/// answers are guarded submits (Framing/FramedSubmits.cs): one the guard didn't pass counts as Cancel too.
/// </summary>
internal sealed class ConfirmDialogs(IDialogService dialogs, FramedSubmits page)
{
    // The dialog takes the focus, not its buttons: nothing that changes something is ready to press on arrival (Dock §12.2).
    internal static readonly DialogOptions Options = new() { CloseOnEscapeKey = true, DefaultFocus = DefaultFocus.Element };

    private bool _open;

    /// <summary>
    /// Two ways of going ahead, and Cancel: true for <paramref name="first"/>, false for <paramref name="other"/>, null
    /// when cancelled.
    /// </summary>
    public async Task<bool?> ChooseAsync(string title, string message, string first, string other)
    {
        if (_open)
        {
            return null;
        }

        _open = true;
        try
        {
            var answer = await dialogs.ShowMessageBoxAsync(title, Guarded(message), yesText: first, noText: other, cancelText: "Cancel", options: Options);
            return answer is null || page.Take(FramedSubmits.Dialog) ? answer : null;
        }
        finally
        {
            _open = false;
        }
    }

    /// <summary>True only when the person chose <paramref name="yes"/>.</summary>
    public async Task<bool> AskAsync(string title, string message, string yes, string? cancel = "Cancel")
    {
        // The circuit runs one event at a time, so the flag needs no lock.
        if (_open)
        {
            return false;
        }

        _open = true;
        try
        {
            return await dialogs.ShowMessageBoxAsync(title, Guarded(message), yesText: yes, cancelText: cancel, options: Options) == true &&
                page.Take(FramedSubmits.Dialog);
        }
        finally
        {
            _open = false;
        }
    }

    // The mark tells the guard that this dialog's answers submit something. The message is text, never markup.
    private static MarkupString Guarded(string message) => new($"<span data-rg-confirm>{HtmlEncoder.Default.Encode(message)}</span>");
}
