using System.Buffers.Text;
using System.Security.Cryptography;

namespace Rigging.Web.Auth;

/// <summary>New values for <see cref="Data.Admin.CredentialStamp"/>: 128 random bits, replaced on every credential change.</summary>
internal static class CredentialStamps
{
    public static string New() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
}
