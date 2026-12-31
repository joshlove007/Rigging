using Microsoft.AspNetCore.Components;
using MudBlazor;
using Rigging.Contracts;

namespace Rigging.Web.Components.Parts;

/// <summary>A host agent's refusal for want of its own alerts: shown with a way straight to where they're set.</summary>
public static class HostAlertRefusal
{
    public const string LinkText = "Set up this host's alerts";

    public static bool IsAbout(string? message) => message is not null &&
        (message.Contains("own alerts first", StringComparison.Ordinal)
         || message.Contains("alert target and test it first", StringComparison.Ordinal)
         || message.Contains("no working alert target", StringComparison.Ordinal));

    /// <summary>Agents from before the words were fixed send people to the host's page, where there's nothing to set.</summary>
    public static string? Words(string? message) =>
        message?.Replace("(on the host's page)", $"({AgentAlertWords.Where})", StringComparison.Ordinal);

    /// <summary>An error snackbar, with a button to the host's alerts when that's what's missing.</summary>
    public static void Refused(this ISnackbar snackbar, NavigationManager navigation, string message, string? hostId)
    {
        ArgumentNullException.ThrowIfNull(snackbar);
        ArgumentNullException.ThrowIfNull(navigation);
        snackbar.Add(Words(message)!, Severity.Error, options =>
        {
            if (IsAbout(message))
            {
                options.Action = LinkText;
                options.OnClick = _ =>
                {
                    navigation.NavigateTo(Links.AgentAlerts(hostId));
                    return Task.CompletedTask;
                };
            }
        });
    }
}
