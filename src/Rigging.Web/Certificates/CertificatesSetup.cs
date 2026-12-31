using Rigging.Web.Certificates;
using Rigging.Web.Expiry;

namespace Rigging.Web;

/// <summary>Certificates Rigging gets for HomePort (contract C26): <c>builder.AddCertificates()</c> in Program.cs.</summary>
public static class CertificatesSetup
{
    public static void AddCertificates(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var services = builder.Services;
        services.AddSingleton<HomePortCertificates>();
        services.AddScoped<ICertificateIssuing, AgentCertificateIssuing>();
        services.AddHostedService<CertificateRenewalWatcher>();
        services.AddExpirySource<HomePortCertificatesExpirySource>();
    }
}
