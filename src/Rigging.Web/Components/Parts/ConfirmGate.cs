using Microsoft.AspNetCore.Components.Authorization;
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

    /// <summary>
    /// The frame guard's ask (Components/Parts/FramedSubmitGuard): always, whatever the setting says, for the one click on
    /// the control called <paramref name="name"/>, which <paramref name="words"/> describe.
    /// </summary>
    Task<bool> RequireForSubmitAsync(string action, string name, string words, CancellationToken ct);
}

internal sealed class DialogConfirmGate(StepUp stepUp, AuthenticationStateProvider authentication, IDialogService dialogs)
    : IConfirmGate
{
    private static readonly DialogOptions Options = new() { CloseOnEscapeKey = true, MaxWidth = MaxWidth.ExtraSmall, FullWidth = true };

    private bool _open;

    public async Task<bool> RequireAsync(ConfirmGroup group, CancellationToken ct)
    {
        var session = await SessionIdAsync();
        return !await stepUp.NeedsAskingAsync(session, group, ct) || await AskAsync(session, group, ct);
    }

    public async Task<bool> RequireNewAsync(ConfirmScope scope, CancellationToken ct) =>
        Framing.FramedSubmit.Anew || await AskAsync(await SessionIdAsync(), scope, ct);

    public async Task<bool> RequireForSubmitAsync(string action, string name, string words, CancellationToken ct) =>
        await AskAsync(await SessionIdAsync(), ConfirmScope.ForSubmit(action), ct, (name, words));

    // Only the session's id, which a live page keeps for its whole life; the session itself is checked in the database.
#pragma warning disable BL0013
    private async Task<string?> SessionIdAsync() =>
        (await authentication.GetAuthenticationStateAsync()).User.FindFirst(AdminClaims.SessionId)?.Value;
#pragma warning restore BL0013

    // One dialog at a time per browser tab; a second click while it's open counts as Cancel.
    private async Task<bool> AskAsync(string? session, ConfirmScope scope, CancellationToken ct, (string Name, string Words)? framed = null)
    {
        if (_open || session is null)
        {
            return false;
        }

        _open = true;
        try
        {
            var parameters = new DialogParameters<ConfirmItsYouDialog>
            {
                { d => d.SessionId, session }, { d => d.Scope, scope }, { d => d.Name, framed?.Name }, { d => d.Words, framed?.Words },
            };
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
