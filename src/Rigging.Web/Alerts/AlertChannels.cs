using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Hosting;
using Rigging.Contracts.Mail;

namespace Rigging.Web.Alerts;

public enum AlertChannel
{
    Email,
    Webhook,
    Ntfy,
}

/// <summary>How one try went. <see cref="Detail"/> is safe to show and audit: never a server's reply, a URL path or a secret.</summary>
internal sealed record ChannelResult(bool Delivered, string Detail, bool Retry);

/// <summary>One address an alert is emailed to.</summary>
internal sealed record EmailRecipient(int AdminId, string Address);

/// <summary>
/// Sends one alert through one channel (for email, to one address), once (<see cref="AlertSender"/> retries), with the
/// settings and secrets of one <see cref="AlertConfig"/>. Ported from HomePort's <c>SecurityAlertChannels</c>; email goes
/// through the mail server set for local sign-in (Settings > Sign-in > Local accounts).
/// </summary>
internal sealed class AlertChannels(LocalSignInStore local, IHttpClientFactory clients, PublicUrl publicUrl, TimeProvider time)
{
    public static string Name(AlertChannel channel) => channel switch
    {
        AlertChannel.Email => "email",
        AlertChannel.Webhook => "webhook",
        _ => "ntfy",
    };

    public static string Words(AlertChannel channel) => channel switch
    {
        AlertChannel.Email => "Email",
        AlertChannel.Webhook => "Webhook",
        _ => "ntfy",
    };

    public static IEnumerable<AlertChannel> Enabled(AlertSettings settings)
    {
        if (settings.Email.Enabled)
        {
            yield return AlertChannel.Email;
        }

        if (settings.Webhook.Enabled)
        {
            yield return AlertChannel.Webhook;
        }

        if (settings.Ntfy.Enabled)
        {
            yield return AlertChannel.Ntfy;
        }
    }

    /// <summary>Whether email can go out: the local sign-in mail server is set up.</summary>
    public bool MailReady => local.Target(local.Current) is not null;

    /// <summary>The chosen admins' addresses, each once: active admins with a usable address.</summary>
    public static async Task<List<EmailRecipient>> RecipientsAsync(RiggingDb db, IReadOnlyCollection<int> adminIds, CancellationToken ct)
    {
        var admins = await db.Admins.AsNoTracking()
            .Where(a => adminIds.Contains(a.Id) && !a.Disabled && a.Status == AdminStatuses.Active && a.Email != null)
            .OrderBy(a => a.Id)
            .Select(a => new { a.Id, a.Email })
            .ToListAsync(ct);
        return [.. admins.Where(a => MailAddresses.IsUsable(a.Email)).Select(a => new EmailRecipient(a.Id, a.Email!))
            .DistinctBy(r => r.Address, StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>Whether <paramref name="recipient"/> may still get alerts, checked before every try, retries included.</summary>
    public static Task<bool> IsStillRecipientAsync(RiggingDb db, EmailRecipient recipient, CancellationToken ct) =>
        db.Admins.AsNoTracking().AnyAsync(a => a.Id == recipient.AdminId && !a.Disabled && a.Status == AdminStatuses.Active
            && a.Email == recipient.Address, ct);

    public Task<ChannelResult> SendAsync(AlertChannel channel, Alert alert, AlertConfig config, string? recipient, CancellationToken ct) => channel switch
    {
        AlertChannel.Email => EmailAsync(alert, recipient, ct),
        AlertChannel.Webhook => WebhookAsync(alert, config, ct),
        _ => NtfyAsync(alert, config, ct),
    };

    private async Task<ChannelResult> EmailAsync(Alert alert, string? to, CancellationToken ct)
    {
        if (to is null)
        {
            return new(false, "No chosen admin has an email address", Retry: false);
        }

        if (local.Target(local.Current) is not { } server)
        {
            return new(false, "No mail server is set up (Settings > Sign-in > Local accounts)", Retry: false);
        }

        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromSeconds(30));
            await SmtpConnection.SendAsync(server,
                new OutgoingMail(to, AlertPayload.EmailSubject(alert), AlertPayload.EmailBody(alert, publicUrl.Base)), time, limit.Token);
            return new(true, $"Sent to {MailAddresses.Mask(to)}", false);
        }
        catch (MailException exception)
        {
            return new(false, $"{MailAddresses.Mask(to)}: {exception.Message}", Retry: true);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(false, $"{MailAddresses.Mask(to)}: the mail server didn't answer within 30 seconds", Retry: true);
        }
    }

    private async Task<ChannelResult> WebhookAsync(Alert alert, AlertConfig config, CancellationToken ct)
    {
        var webhook = config.Settings.Webhook;
        var url = config.Secrets.WebhookUrl ?? string.Empty;
        if (url.Length == 0)
        {
            return new(false, "No webhook address is stored", Retry: false);
        }

        if (AlertNetwork.Problem(url, "webhook address", webhook.AllowLan) is { } problem)
        {
            return new(false, problem, Retry: false);
        }

        if (config.Secrets.WebhookSecret is not { Length: > 0 } secret)
        {
            return new(false, "No signing secret is stored", Retry: false);
        }

        var body = AlertPayload.Webhook(alert);
        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = Json(body) };
        request.Headers.Add(AlertPayload.EventHeader, Alert.Key(alert.Event));
        request.Headers.Add(AlertPayload.SignatureHeader, AlertPayload.Sign(body, secret));
        return await PostAsync(request, webhook.AllowLan, ct);
    }

    private async Task<ChannelResult> NtfyAsync(Alert alert, AlertConfig config, CancellationToken ct)
    {
        var ntfy = config.Settings.Ntfy;
        if (AlertNetwork.Problem(ntfy.Server, "ntfy server", ntfy.AllowLan) is { } problem)
        {
            return new(false, problem, Retry: false);
        }

        var topic = config.Secrets.NtfyTopic;
        if (!AlertSettingsStore.IsTopic(topic))
        {
            return new(false, "No usable ntfy topic is set", Retry: false);
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, AlertNetwork.PublishUri(ntfy.Server)) { Content = Json(AlertPayload.Ntfy(alert, topic!)) };
        if (config.Secrets.NtfyToken is { Length: > 0 } token)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return await PostAsync(request, ntfy.AllowLan, ct);
    }

    private async Task<ChannelResult> PostAsync(HttpRequestMessage request, bool allowLan, CancellationToken ct)
    {
        var client = clients.CreateClient(allowLan ? AlertNetwork.LanClient : AlertNetwork.Client);
        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            var status = (int)response.StatusCode;
            var words = $"HTTP {status.ToString(CultureInfo.InvariantCulture)}";
            return response.IsSuccessStatusCode
                ? new(true, words, false)
                : new(false, words, Retry: status >= 500 || response.StatusCode is HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests);
        }
        catch (HttpRequestException exception) when (AlertNetwork.IsBlockedAddress(exception))
        {
            return new(false, "Address not allowed (loopback, link-local, metadata, or LAN without \"Allow LAN addresses\")", Retry: false);
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(false, $"No answer within {(int)AlertNetwork.Timeout.TotalSeconds} seconds", Retry: true);
        }
        catch (HttpRequestException)
        {
            // The type only: messages can carry the address, whose path may hold a token.
            return new(false, "Couldn't connect or the certificate was refused", Retry: true);
        }
    }

    private static ByteArrayContent Json(byte[] body)
    {
        var content = new ByteArrayContent(body);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        return content;
    }
}
