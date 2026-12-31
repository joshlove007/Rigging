using System.Net.Mail;

namespace Rigging.Contracts.Mail;

/// <summary>Which addresses Rigging sends to or from (from HomePort).</summary>
internal static class MailAddresses
{
    /// <summary>
    /// A plain ASCII address (<c>name@example.com</c>, nothing around it). ASCII only: international addresses need
    /// SMTPUTF8, which the mailer doesn't speak.
    /// </summary>
    public static bool IsUsable([System.Diagnostics.CodeAnalysis.NotNullWhen(true)] string? address)
    {
        if (string.IsNullOrWhiteSpace(address) || address.Length > 254 || !address.All(c => c is > ' ' and < (char)127))
        {
            return false;
        }

        return MailAddress.TryCreate(address, out var parsed) && parsed.Address == address && parsed.DisplayName.Length == 0 &&
               parsed.Host.Contains('.', StringComparison.Ordinal);
    }

    /// <summary>The first letter and the domain, for pages and the audit log: <c>j***@example.com</c>.</summary>
    public static string Mask(string address)
    {
        var at = address.LastIndexOf('@');
        return at <= 0 ? "***" : $"{address[0]}***{address[at..]}";
    }
}
