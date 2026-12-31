using Microsoft.EntityFrameworkCore;
using Rigging.Web.Auth;
using Rigging.Web.Components.SignInAdmin;

namespace Rigging.Web.Expiry;

/// <summary>
/// What the control plane knows the expiry of itself: sign-in providers' client secrets (the date an admin typed) and
/// certificates (the public certificate's end), the API tokens Rigging issues, and enrollment codes not used yet.
/// </summary>
internal sealed class RiggingExpirySource(SignInSettings signIn, SignInProviderStore providers) : IExpirySource
{
    public const string SourceId = "rigging";

    /// <summary>A token that ran out this long ago drops off the list.</summary>
    public static readonly TimeSpan ShowExpiredTokensFor = TimeSpan.FromDays(30);

    public string Id => SourceId;

    public bool Probes => false;

    public async Task<ExpirySourceResult> ReadAsync(ExpiryReadContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);
        var items = new List<ExpiryItem>();
        var notes = new List<string>();
        foreach (var provider in signIn.Providers.Values.Where(p => p.Enabled).OrderBy(p => p.Id, StringComparer.Ordinal))
        {
            var use = new ExpiryUse($"Signing in to Rigging with {provider.Name}");
            var open = new ExpiryAction("Open provider", $"{SignInSettingsPage.Path}/{Uri.EscapeDataString(provider.Id)}", TopLevelOnly: true);
            if (provider.UsesCertificate)
            {
                // The public certificate's end date only; the key is never looked at.
                using var certificate = providers.Certificate(provider);
                if (certificate is null)
                {
                    notes.Add($"The certificate of sign-in provider {provider.Name} can't be read.");
                    continue;
                }

                var notAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
                var notBefore = new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero);
                items.Add(new ExpiryItem($"{SourceId}:signin-certificate:{provider.Id}", provider.Name, "Sign-in certificate", [use],
                    notAfter, Lifetime: notAfter - notBefore, Action: open,
                    Steps: provider.CertificateFile is null
                        ? ["Create a new certificate on the provider's page, upload its public part to the app registration, then save."]
                        : [$"Replace the certificate file ({Path.GetFileName(provider.CertificateFile)}) and upload its public part to the app registration."]));
            }
            else if (provider.ClientAuth == "secret")
            {
                items.Add(new ExpiryItem($"{SourceId}:signin-secret:{provider.Id}", provider.Name, "Sign-in client secret", [use],
                    provider.SecretExpires is { } date ? ManualDate.EndOf(date) : null, Action: open,
                    Note: provider.SecretExpires is null ? "Enter the secret's end date on the provider's page." : null,
                    Steps: ["Make a new client secret at the provider, enter it and its end date on the provider's page, then save."]));
            }
        }

        var since = context.Now - ShowExpiredTokensFor;
        var tokens = await context.Db.ApiTokens.AsNoTracking()
            .Where(t => t.RevokedAt == null && t.ExpiresAt > since)
            .Join(context.Db.Admins.AsNoTracking(), t => t.CreatedByAdminId, a => a.Id, (t, a) => new { t.Id, t.Name, t.Prefix, t.CreatedAt, t.ExpiresAt, Admin = a.UserName })
            .ToListAsync(ct);
        var tokenPage = new ExpiryAction("Open API tokens", "/settings/tokens", TopLevelOnly: true);
        items.AddRange(tokens.Select(t => new ExpiryItem($"{SourceId}:api-token:{t.Id}", $"{t.Name} ({t.Prefix}…)", "API token",
            [new ExpiryUse($"Rigging's API, for {t.Admin}")], t.ExpiresAt, Lifetime: t.ExpiresAt - t.CreatedAt, Action: tokenPage,
            Steps: ["Make a new token on the API tokens page and give it to what uses this one, then revoke this one."])));

        var codes = await context.Db.Admins.AsNoTracking()
            .Where(a => a.EnrollmentCodeHash != null && a.EnrollmentCodeExpiresAt > context.Now && !a.Disabled)
            .Select(a => new { a.Id, a.UserName, a.EnrollmentCodeExpiresAt })
            .ToListAsync(ct);
        items.AddRange(codes.Select(c => new ExpiryItem($"{SourceId}:enrollment:{c.Id}", $"for {c.UserName}", "Enrollment code",
            [new ExpiryUse($"Setting up two-factor sign-in for {c.UserName}")], c.EnrollmentCodeExpiresAt, Lifetime: EnrollmentCodes.Lifetime,
            Warns: false, Action: new ExpiryAction("Open users", "/settings/users", TopLevelOnly: true),
            Steps: ["If it runs out before it's used, issue a new one from Users."])));

        return new ExpirySourceResult(items, notes);
    }
}
