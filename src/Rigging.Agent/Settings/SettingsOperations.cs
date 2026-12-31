using System.Security.Cryptography;
using Rigging.Agent.Dns;
using Rigging.Agent.Library;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Settings;

/// <summary><c>settings.get</c>, <c>settings.set</c> and <c>settings.test</c>.</summary>
internal sealed class SettingsOperations(
    AgentSettings settings, DnsRecords dns, HttpMessageHandler arcane, string hostId, string sealingKeyPath)
    : IDisposable
{
    public void Dispose() => arcane.Dispose();

    public AgentSettingsView Get() =>
        new(settings.Dns().View, settings.Arcane().View, SealedSecrets.IsSupported && File.Exists(sealingKeyPath));

    public SettingsResult Set(SettingsArgs args)
    {
        try
        {
            var secret = Open(args);
            if (args.Section == SettingsSections.Dns && args.Dns is { } d)
            {
                settings.SaveDns(d, secret, args.ClearSecret);
                var view = settings.Dns().View;
                return new(true, view.Problem is null ? "Saved." : $"Saved. {view.Problem}", Get());
            }

            if (args.Section == SettingsSections.Arcane && args.Arcane is { } a)
            {
                settings.SaveArcane(a, secret, args.ClearSecret);
                var view = settings.Arcane().View;
                return new(true, view.Problem is null ? "Saved." : $"Saved. {view.Problem}", Get());
            }

            return new(false, "Nothing to save.");
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
        {
            return new(false, e is AgentRefusal ? e.Message : "The agent couldn't write its state folder.");
        }
    }

    public async Task<SettingsResult> TestAsync(SettingsArgs args, CancellationToken ct)
    {
        string? secret;
        try
        {
            secret = Open(args);
        }
        catch (AgentRefusal e)
        {
            return new(false, e.Message);
        }

        if (args.Section == SettingsSections.Dns)
        {
            var (d, view) = settings.Dns(args.Dns, secret);
            if (d is null)
            {
                return new(false, view.Problem!);
            }

            var (ok, message) = await dns.TestAsync(d, ct);
            return new(ok, message);
        }

        var (current, arcaneView) = settings.Arcane(args.Arcane, secret);
        if (arcaneView.Problem is { } problem)
        {
            return new(false, problem);
        }

        try
        {
            using var http = new HttpClient(arcane, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(20) };
            var client = new ArcaneClient(http, new Uri(current.Url!), current.Environment, current.ReadApiKey()!);
            var count = await client.CountProjectsAsync(ct);
            return new(true, $"Connected to Arcane: {count} projects in environment {current.Environment}.");
        }
        catch (ArcaneException e)
        {
            return new(false, e.Message);
        }
        catch (Exception e) when (e is HttpRequestException or IOException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return new(false, "The agent couldn't reach Arcane at that address.");
        }
    }

    private string? Open(SettingsArgs args)
    {
        if (args.SealedSecret is not { } box)
        {
            return null;
        }

        try
        {
            return SealedSecrets.Open(File.ReadAllText(sealingKeyPath), box,
                SettingsArgs.SecretContext(hostId, args.Section));
        }
        catch (Exception e) when (e is CryptographicException or IOException or UnauthorizedAccessException
            or ArgumentException or PlatformNotSupportedException)
        {
            throw new AgentRefusal("The agent couldn't decrypt the secret. Pair the host again.", e);
        }
    }
}
