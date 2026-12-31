using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.JSInterop;
using MudBlazor;
using Rigging.Web.Auth;

namespace Rigging.Web.Components.Parts;

/// <summary>
/// The dialog half of "Confirm it's you" (the server's half is <see cref="Auth.StepUp"/>): a page calls it before a
/// sensitive change, it asks only when it has to, and the change carries on. The shared library replaces both later
/// (OwnWaters C27), so pages call nothing else.
/// </summary>
internal interface IConfirmGate
{
    /// <summary>
    /// Confirms it's the signed-in admin before a change of <paramref name="group"/>, in a dialog over the page when it
    /// has to. False when they cancelled.
    /// </summary>
    Task<bool> RequireAsync(ConfirmGroup group, CancellationToken ct);

    /// <summary>
    /// Always asks, for a confirm made for exactly this change: before the setting is changed to ask less, or a site is
    /// let frame Rigging.
    /// </summary>
    Task<bool> RequireNewAsync(ConfirmScope scope, CancellationToken ct);
}

internal sealed class DialogConfirmGate(StepUp stepUp, AuthenticationStateProvider authentication, IDialogService dialogs, IJSRuntime js)
    : IConfirmGate
{
    private static readonly DialogOptions Options = new() { CloseOnEscapeKey = true, MaxWidth = MaxWidth.ExtraSmall, FullWidth = true };

    private bool _open;

    public async Task<bool> RequireAsync(ConfirmGroup group, CancellationToken ct)
    {
        var session = await SessionIdAsync();
        return !await stepUp.NeedsAskingAsync(session, group, await DockedAsync(ct), ct) || await AskAsync(session, group, ct);
    }

    public async Task<bool> RequireNewAsync(ConfirmScope scope, CancellationToken ct) =>
        await AskAsync(await SessionIdAsync(), scope, ct);

    // Only the session's id, which a live page keeps for its whole life; the session itself is checked in the database.
#pragma warning disable BL0013
    private async Task<string?> SessionIdAsync() =>
        (await authentication.GetAuthenticationStateAsync()).User.FindFirst(AdminClaims.SessionId)?.Value;
#pragma warning restore BL0013

    // In another site's frame a confirm has to be recent, whatever the setting. When the browser can't be asked, as if
    // framed: it asks more, never less.
    private async Task<bool> DockedAsync(CancellationToken ct)
    {
        try
        {
            await using var module = await js.InvokeAsync<IJSObjectReference>("import", ct, "./js/confirm.js");
            return await module.InvokeAsync<bool>("isFramed", ct);
        }
        catch (Exception e) when (e is JSException or JSDisconnectedException or InvalidOperationException)
        {
            return true;
        }
    }

    // One dialog at a time per browser tab; a second click while it's open counts as Cancel.
    private async Task<bool> AskAsync(string? session, ConfirmScope scope, CancellationToken ct)
    {
        if (_open || session is null)
        {
            return false;
        }

        _open = true;
        try
        {
            var parameters = new DialogParameters<ConfirmItsYouDialog> { { d => d.SessionId, session }, { d => d.Scope, scope } };
            var dialog = await dialogs.ShowAsync<ConfirmItsYouDialog>("Confirm it's you", parameters, Options);
            // The page that asked was left: the change it was for won't run, so the dialog goes too.
            await using var cancelled = ct.Register(dialog.Close);
            return await dialog.Result is { Canceled: false } && !ct.IsCancellationRequested;
        }
        finally
        {
            _open = false;
        }
    }
}
