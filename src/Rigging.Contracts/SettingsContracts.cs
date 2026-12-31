namespace Rigging.Contracts;

/// <summary>Where an agent setting in effect comes from. A value saved from the UI wins over the environment.</summary>
public enum SettingSource { Unset, Ui, Environment, Default }

/// <summary>One setting in effect. A secret's <see cref="Value"/> is only ever <see cref="Masked"/>.</summary>
public sealed record SettingValue(string? Value, SettingSource Source)
{
    public const string Masked = "••••••••";
}

/// <summary>The agent's Azure DNS settings in effect (<c>settings.get</c>).</summary>
/// <param name="Problem">Why DNS can't be used, or null.</param>
public sealed record DnsSettingsView(
    bool Configured,
    string? Problem,
    SettingValue TenantId,
    SettingValue SubscriptionId,
    SettingValue ResourceGroup,
    SettingValue Zone,
    SettingValue ClientId,
    SettingValue Ttl,
    SettingValue ClientSecret,
    SettingValue CertificateFile);

/// <summary>The agent's Arcane settings in effect (<c>settings.get</c>).</summary>
public sealed record ArcaneSettingsView(
    bool Configured, string? Problem, SettingValue Url, SettingValue Environment, SettingValue ApiKey,
    SettingValue? WebUrl = null);

/// <param name="CanReceiveSecrets">False when the agent can't decrypt secrets sent from the UI.</param>
public sealed record AgentSettingsView(DnsSettingsView Dns, ArcaneSettingsView Arcane, bool CanReceiveSecrets = true);

/// <summary>Azure DNS values typed in the UI. An empty value removes the saved one, so the environment applies.</summary>
public sealed record DnsSettingsInput(
    string? TenantId = null,
    string? SubscriptionId = null,
    string? ResourceGroup = null,
    string? Zone = null,
    string? ClientId = null,
    int? Ttl = null);

/// <param name="WebUrl">Where people open Arcane, for links; null keeps the saved one, empty removes it.</param>
public sealed record ArcaneSettingsInput(string? Url = null, string? Environment = null, string? WebUrl = null);

public static class SettingsSections
{
    public const string Dns = "dns";
    public const string Arcane = "arcane";
}

/// <summary>
/// <c>settings.set</c> and <c>settings.test</c> for one section. For a test, a null section input tests what's in effect.
/// </summary>
/// <param name="SealedSecret">A new client secret or API key (see <c>SealedSecrets</c>); null keeps the saved one.</param>
/// <param name="ClearSecret">Removes the saved secret.</param>
public sealed record SettingsArgs(
    string Section,
    DnsSettingsInput? Dns = null,
    ArcaneSettingsInput? Arcane = null,
    string? SealedSecret = null,
    bool ClearSecret = false)
{
    /// <summary>What a sealed secret for this section on a host is bound to.</summary>
    public static string SecretContext(string hostId, string section) => $"{hostId}|{section}";
}

/// <summary>The answer to <c>settings.set</c> and <c>settings.test</c>: a sentence that's safe to show.</summary>
public sealed record SettingsResult(bool Ok, string Message, AgentSettingsView? Settings = null);
