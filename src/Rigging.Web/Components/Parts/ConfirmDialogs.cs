using MudBlazor;

namespace Rigging.Web.Components.Parts;

/// <summary>
/// The yes-or-cancel questions the admin pages ask, one at a time per browser tab: a second click while one is open
/// (a double-click on Restart, say) gets no second dialog and counts as Cancel. Escape closes them, like Cancel.
/// </summary>
public sealed class ConfirmDialogs(IDialogService dialogs)
{
    internal static readonly DialogOptions Options = new() { CloseOnEscapeKey = true };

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
            return await dialogs.ShowMessageBoxAsync(title, message, yesText: first, noText: other, cancelText: "Cancel", options: Options);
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
            return await dialogs.ShowMessageBoxAsync(title, message, yesText: yes, cancelText: cancel, options: Options) == true;
        }
        finally
        {
            _open = false;
        }
    }
}
