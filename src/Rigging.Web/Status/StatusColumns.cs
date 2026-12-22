using System.Globalization;
using System.Net;
using Rigging.Contracts;
using Rigging.Web.HomePort;
using Rigging.Web.Status.Catalog;

namespace Rigging.Web.Status;

/// <summary>The columns of §6.2 that only need an app's own facts.</summary>
internal static class StatusColumns
{
    private const int ExpiringWithinDays = 14;

    public static DnsCheck Dns(string host, IReadOnlyList<IPAddress>? resolved, IReadOnlyList<IPAddress> expected)
    {
        if (resolved is null)
        {
            return new DnsCheck(host, DnsState.NotChecked, [], $"{host}: DNS not checked");
        }

        var addresses = resolved.Select(a => a.ToString()).ToList();
        if (addresses.Count == 0)
        {
            return new DnsCheck(host, DnsState.DoesNotResolve, [], $"{host} doesn't resolve");
        }

        // Compared per address family, so an AAAA record isn't "wrong" when only an IPv4 address is expected.
        var wrong = resolved.Where(a => expected.Any(e => e.AddressFamily == a.AddressFamily) && !expected.Contains(a)).ToList();
        var list = string.Join(", ", addresses);
        return wrong.Count > 0
            ? new DnsCheck(host, DnsState.WrongIp, addresses, $"{host} resolves to {list}, expected {string.Join(", ", expected)}")
            : new DnsCheck(host, DnsState.Resolves, addresses, $"{host} resolves to {list}");
    }

    public static CertificateCheck Certificate(string host, CertificateStatus? cert, DateTimeOffset now)
    {
        if (cert is null)
        {
            return new CertificateCheck(host, CertificateState.NotChecked, null, null, $"{host}: certificate not checked");
        }

        if (!cert.Reachable)
        {
            return new CertificateCheck(host, CertificateState.Unreachable, null, null, $"Couldn't reach {host} over TLS");
        }

        if (cert.NotAfter is not { } notAfter)
        {
            return new CertificateCheck(host, CertificateState.Invalid, null, cert.Issuer, $"The certificate for {host} has no expiry date");
        }

        var days = (int)Math.Floor((notAfter - now).TotalDays);
        var date = notAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        if (notAfter <= now)
        {
            return new CertificateCheck(host, CertificateState.Invalid, days, cert.Issuer, $"The certificate for {host} expired on {date}");
        }

        if (cert.Names.Count > 0 && !cert.Names.Any(n => NameCovers(n, host)))
        {
            return new CertificateCheck(host, CertificateState.NameMismatch, days, cert.Issuer, $"The certificate doesn't cover {host}");
        }

        if (!cert.ChainValid)
        {
            return new CertificateCheck(host, CertificateState.Invalid, days, cert.Issuer, $"The certificate for {host} isn't trusted");
        }

        var inDays = days == 1 ? "1 day" : $"{days} days";
        return days < ExpiringWithinDays
            ? new CertificateCheck(host, CertificateState.Expiring, days, cert.Issuer, $"The certificate for {host} expires in {inDays}")
            : new CertificateCheck(host, CertificateState.Valid, days, cert.Issuer, $"Valid, expires in {inDays}");
    }

    /// <summary>A certificate name covers a host when it's the same name, or a wildcard for exactly one more label.</summary>
    internal static bool NameCovers(string certName, string host)
    {
        var name = certName.Trim().TrimEnd('.').ToLowerInvariant();
        host = host.TrimEnd('.').ToLowerInvariant();
        if (!name.StartsWith("*.", StringComparison.Ordinal))
        {
            return name == host;
        }

        var suffix = name[1..];
        return host.EndsWith(suffix, StringComparison.Ordinal)
            && host.Length > suffix.Length
            && !host[..^suffix.Length].Contains('.', StringComparison.Ordinal);
    }

    public static TabStatus Tab(HomePortSnapshot? homePort, IReadOnlyList<string> hosts)
    {
        if (homePort?.Tabs is not { } tabs)
        {
            return new TabStatus(TabState.Unknown, [], homePort switch
            {
                null => "HomePort isn't connected",
                { TabsNotOffered: true } => "HomePort doesn't offer tabs yet",
                _ => "HomePort's tabs couldn't be read",
            });
        }

        if (hosts.Count == 0)
        {
            return new TabStatus(TabState.Unknown, [], "No known address to match tabs against");
        }

        var found = tabs.Where(t => HomePortJson.NormalizeHost(t.Url) is { } h && hosts.Contains(h)).ToList();
        if (found.Count == 0)
        {
            return new TabStatus(TabState.None, [], "No tab");
        }

        var text = string.Join(", ", found.Select(t =>
            (t.Category is null ? t.Name : $"{t.Name} ({t.Category})") + (t.Enabled ? "" : ": turned off in HomePort")));
        return new TabStatus(found.Any(t => t.Enabled) ? TabState.Found : TabState.Disabled, found, text);
    }

    public static SignInStatus SignIn(IReadOnlyList<KnownApp> recognized)
    {
        var supports = recognized.Select(r => r.SignIn).Distinct().ToList();
        var support = supports.Count == 1 ? supports[0] : SignInSupport.Unknown;
        var notes = recognized.Count == 1 ? recognized[0].OidcNotes : null;
        var text = support switch
        {
            SignInSupport.Oidc => "Supports OIDC; configured: unknown",
            SignInSupport.GateOnly => "Relies on the gate for sign-in; configured: unknown",
            SignInSupport.Own => "Has its own sign-in; configured: unknown",
            _ => "Sign-in support unknown",
        };
        return new SignInStatus(support, SignInConfigured.Unknown, notes, text);
    }

    public static HealthStatus Health(IReadOnlyList<ContainerInfo> containers, IReadOnlyList<GateApp> routes)
    {
        var total = containers.Count;
        // Docker keeps a stopped container's last health status; only a running container's check means anything now.
        var live = containers.Where(c => c.State == ContainerState.Running).ToList();
        var running = live.Count;
        var state =
            running == 0 ? ContainerHealth.NotRunning
            : running < total ? ContainerHealth.PartlyRunning
            : live.Any(c => c.Health == HealthState.Unhealthy) ? ContainerHealth.SomeUnhealthy
            : live.Any(c => c.Health == HealthState.Starting) ? ContainerHealth.Starting
            : live.Any(c => c.Health == HealthState.Unknown) ? ContainerHealth.Unknown
            : live.Any(c => c.Health == HealthState.Healthy) ? ContainerHealth.AllHealthy
            : ContainerHealth.NoCheck;

        // Any unhealthy route wins; otherwise any healthy one is evidence, and routes not checked yet add nothing.
        GateHealth? gate = routes.Count == 0 ? null
            : routes.Any(r => r.Health == GateHealth.Unhealthy) ? GateHealth.Unhealthy
            : routes.Any(r => r.Health == GateHealth.Healthy) ? GateHealth.Healthy
            : GateHealth.Unknown;

        // The status code of the route the text describes: the first unhealthy one, or the first healthy one.
        var gateStatusCode = gate switch
        {
            GateHealth.Unhealthy => routes.First(r => r.Health == GateHealth.Unhealthy).HealthStatusCode,
            GateHealth.Healthy => routes.Where(r => r.Health == GateHealth.Healthy).Select(r => r.HealthStatusCode).FirstOrDefault(c => c is not null),
            _ => null,
        };

        // A container that isn't running decides the verdict; the gate's check is extra evidence for a running app,
        // but "unknown" from the gate adds nothing: never invent up. Nor does a healthy gate vouch for a container whose
        // health couldn't be read.
        var overall =
            state == ContainerHealth.NotRunning ? HealthVerdict.NotRunning
            : state == ContainerHealth.PartlyRunning ? HealthVerdict.PartlyRunning
            : state == ContainerHealth.SomeUnhealthy || gate == GateHealth.Unhealthy ? HealthVerdict.Unhealthy
            : state == ContainerHealth.Starting ? HealthVerdict.Starting
            : state == ContainerHealth.Unknown ? HealthVerdict.Unknown
            : state == ContainerHealth.AllHealthy || gate == GateHealth.Healthy ? HealthVerdict.Healthy
            : gate == GateHealth.Unknown ? HealthVerdict.Unknown
            : HealthVerdict.NoCheck;

        var text = state switch
        {
            ContainerHealth.SomeUnhealthy => "Unhealthy",
            ContainerHealth.NotRunning => "Not running",
            ContainerHealth.PartlyRunning => "Partly running",
            ContainerHealth.Starting => "Starting",
            ContainerHealth.AllHealthy => "Healthy",
            ContainerHealth.Unknown => "Health unknown: " + string.Join(", ", live.Where(c => c.Health == HealthState.Unknown)
                .Select(AppGrouping.ContainerName)) + " couldn't be inspected",
            _ => "No health check",
        };
        text += $" ({running} of {total} running)";
        // In a partly running app, a running container's failing check is still worth saying.
        if (state == ContainerHealth.PartlyRunning
            && live.Where(c => c.Health == HealthState.Unhealthy).Select(AppGrouping.ContainerName).ToList() is { Count: > 0 } sick)
        {
            text += $"; {string.Join(", ", sick)} {(sick.Count == 1 ? "is" : "are")} unhealthy";
        }
        if (gate is { } g)
        {
            text += g switch
            {
                GateHealth.Healthy when gateStatusCode is { } code => $"; gate: up (HTTP {code})",
                GateHealth.Healthy => "; gate: up",
                GateHealth.Unhealthy when gateStatusCode is { } code => $"; gate: the app answers HTTP {code}",
                GateHealth.Unhealthy => "; gate: can't reach the app",
                _ => "; gate: unknown",
            };
        }

        return new HealthStatus(overall, state, gate, gateStatusCode, running, total, text);
    }

    public static IEnumerable<ExposureWarning> Exposure(ContainerInfo container, bool hasRoute)
    {
        var name = AppGrouping.ContainerName(container);
        if (!container.Inspected)
        {
            // Its empty ports and risk flags mean "not known", never "safe".
            yield return new ExposureWarning(ExposureKind.NotInspected, name,
                $"Couldn't inspect {name}; its ports, mounts and risk aren't known");
            yield break;
        }

        foreach (var port in container.Ports.Where(p => !p.IsLoopback))
        {
            var ip = port.HostIp.Length == 0 ? "0.0.0.0" : port.HostIp;
            var endpoint = EndpointMatcher.FormatEndpoint(ip, port.HostPort);
            if (!string.Equals(port.Protocol, "tcp", StringComparison.OrdinalIgnoreCase))
            {
                endpoint += $"/{port.Protocol}";
            }

            var text = hasRoute ? $"{name} is reachable on {endpoint}, bypassing the gate" : $"{name} is published on {endpoint}";
            yield return new ExposureWarning(ExposureKind.PublishedPort, name, text, ip, port.HostPort, hasRoute);
        }

        if (container.Networks.Any(n => n.IsDefaultBridge))
        {
            yield return new ExposureWarning(ExposureKind.DefaultBridge, name,
                $"{name} is on Docker's default bridge network, which every container there can reach");
        }

        var risk = container.Risk;
        if (risk.Privileged)
        {
            yield return new ExposureWarning(ExposureKind.Privileged, name, $"{name} runs privileged, with full access to the host");
        }

        if (risk.HostNetwork)
        {
            yield return new ExposureWarning(ExposureKind.HostNetwork, name,
                $"{name} uses the host's network, so every port it listens on is exposed");
        }

        if (risk.HostPid)
        {
            yield return new ExposureWarning(ExposureKind.HostPid, name, $"{name} shares the host's processes");
        }

        if (risk.DockerSocketMounted)
        {
            yield return new ExposureWarning(ExposureKind.DockerSocket, name, $"{name} has the Docker socket, which is root on the host");
        }

        if (risk.Devices)
        {
            yield return new ExposureWarning(ExposureKind.Devices, name, $"{name} has host devices mapped in");
        }

        if (risk.CapAdd.Count > 0)
        {
            yield return new ExposureWarning(ExposureKind.CapAdd, name, $"{name} adds capabilities: {string.Join(", ", risk.CapAdd)}");
        }
    }
}
