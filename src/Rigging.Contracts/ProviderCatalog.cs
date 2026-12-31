namespace Rigging.Contracts;

public enum ConnectionKind { Dns, Containers, Portal, ReverseProxy, Router, Registry, Vpn }

/// <summary>One setting of a connection. Secrets are write-only.</summary>
public sealed record ProviderField(
    string Key, string Label, bool Secret = false, bool Required = true, string? Default = null, string? Help = null)
{
    /// <summary>A password a person chose: kept exactly, spaces and all (an API key or token is trimmed).</summary>
    public bool Password { get; init; }
}

/// <summary>A kind of connection Rigging knows. <see cref="OnAgent"/> ones are kept by a host's agent.</summary>
/// <param name="Derived">Comes with another connection (HomePort's gate); it can't be added on its own.</param>
public sealed record ProviderType(
    string Id, ConnectionKind Kind, string Name, bool OnAgent, IReadOnlyList<ProviderField> Fields, bool Derived = false)
{
    /// <summary>How to get what the fields ask for, shown with the form.</summary>
    public IReadOnlyList<string> Steps { get; init; } = [];
}

public static class ProviderCatalog
{
    public const string AzureDns = "azure-dns";
    public const string DuckDns = "duckdns";
    public const string Arcane = "arcane";
    public const string HomePort = "homeport";
    public const string HomePortGate = "homeport-gate";
    public const string SynologyProxy = "synology-proxy";
    public const string CaddyEdge = "caddy-edge";
    public const string Unifi = "unifi";
    public const string Registry = "registry";
    public const string Gluetun = "gluetun";

    public static readonly IReadOnlyList<ProviderType> All =
    [
        new(AzureDns, ConnectionKind.Dns, "Azure DNS", true,
        [
            new("tenantId", "Tenant ID"),
            new("clientId", "Client (application) ID"),
            new("clientSecret", "Client secret", Secret: true),
            new("zones", "DNS zones", Help: "One per line: subscription ID/resource group/zone"),
            new("ttl", "TTL in seconds", Required: false, Default: "3600"),
        ]),
        new(DuckDns, ConnectionKind.Dns, "DuckDNS (free)", true,
        [
            new("names", "Names", Help: "Your DuckDNS names, one per line, without .duckdns.org"),
            new("token", "Token", Secret: true),
        ])
        {
            Steps =
            [
                "Sign in at https://www.duckdns.org (free, no domain needed).",
                "Add a name, such as myhome. Your apps will be app.myhome.duckdns.org.",
                "Copy the token shown at the top of the page, and enter it here with your names.",
                "On your router, forward port 443 to the host that serves your apps.",
            ],
        },
        new(Arcane, ConnectionKind.Containers, "Arcane", true,
        [
            new("url", "Arcane address"),
            new("apiKey", "API key", Secret: true),
            new("environment", "Environment", Required: false, Default: "0"),
            new("webUrl", "Web address", Required: false, Help: "Where you open Arcane, for links"),
        ]),
        new(HomePort, ConnectionKind.Portal, "HomePort", false,
        [
            new("url", "HomePort address"),
            new("token", "Service token", Secret: true),
        ]),
        new(HomePortGate, ConnectionKind.ReverseProxy, "HomePort gate", false, [], Derived: true),
        new(CaddyEdge, ConnectionKind.ReverseProxy, "Caddy", true, [], Derived: true),
        new(SynologyProxy, ConnectionKind.ReverseProxy, "Synology DSM", true,
        [
            new("url", "DSM address", Help: "Such as https://192.168.1.10:5001"),
            new("account", "Account", Help: "A dedicated DSM account in the administrators group, without 2-step verification"),
            new("password", "Password", Secret: true) { Password = true },
            new("fingerprint", "Certificate SHA-256", Required: false, Help: "For DSM with a self-signed certificate"),
        ]),
        new(Unifi, ConnectionKind.Router, "UniFi", true,
        [
            new("url", "Console address"),
            new("apiKey", "API key", Secret: true),
            new("site", "Site", Required: false, Default: "default"),
            new("fingerprint", "Certificate SHA-256", Required: false, Help: "For a console with a self-signed certificate"),
        ]),
        new(Registry, ConnectionKind.Registry, "Image registry", true,
        [
            new("url", "Registry address", Help: "The registry in your image names, such as ghcr.io or registry.example.com:5000. For Docker Hub, docker.io"),
            new("username", "User name"),
            new("password", "Password or access token", Secret: true) { Password = true },
        ]),
        new(Gluetun, ConnectionKind.Vpn, "Gluetun control server", true,
        [
            new("url", "Control server address", Help: "Such as http://192.168.1.10:8000"),
            new("container", "VPN container", Help: "The gluetun container's name, such as gluetun"),
            new("apiKey", "API key", Secret: true, Required: false, Help: "Only if its control server asks for one"),
        ])
        {
            Steps =
            [
                "Rigging finds the control server by itself when the VPN container publishes port 8000 and asks for no key.",
                "Otherwise enter its address here. It answers on port 8000 of the VPN container.",
                "If it asks for a key: make one with docker run --rm qmcgaw/gluetun genkey, give gluetun an apikey role for GET /v1/publicip/ip, GET /v1/vpn/status and GET /v1/portforward, and enter the same key here.",
            ],
        },
    ];

    public static ProviderType? Find(string? id) => All.FirstOrDefault(p => p.Id == id);
}

/// <summary>A connection as the agent reports it. Secret values are only <see cref="SettingValue.Masked"/>.</summary>
public sealed record AgentConnection(
    string Id, string Provider, string Name, bool Configured, string? Problem, IReadOnlyDictionary<string, SettingValue> Values);

public sealed record AgentConnectionList(IReadOnlyList<AgentConnection> Connections, bool CanReceiveSecrets);

/// <summary><c>connections.save</c> and <c>connections.test</c>. A null <see cref="Id"/> adds a connection.</summary>
/// <param name="SealedSecrets">New secrets by field, sealed to the agent; fields left out keep what's saved.</param>
public sealed record ConnectionArgs(
    string? Id,
    string Provider,
    string Name,
    IReadOnlyDictionary<string, string> Values,
    IReadOnlyDictionary<string, string>? SealedSecrets = null,
    IReadOnlyList<string>? ClearSecrets = null)
{
    public static string SecretContext(string hostId, string provider, string field) => $"{hostId}|connection|{provider}|{field}";
}

public sealed record ConnectionIdArgs(string Id);

public sealed record ConnectionReply(bool Ok, string Message, string? Id = null);
