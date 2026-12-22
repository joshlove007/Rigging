using Rigging.Web.Auth;
using ZXing.Common;
using ZXing.QrCode.Internal;

namespace Rigging.Tests.WebAuth;

// Rigging writes its own QR codes; these are read back with ZXing.Net (test only), an independent decoder.
public sealed class QrCodeTests
{
    private const string LongName = "a-very-long-admin-name.with_all-the-characters.allowed-0123456789";

    [Fact]
    public void Sign_in_qr_codes_decode_to_the_exact_otpauth_uri()
    {
        var secret = Totp.NewSecret();
        var shortUri = Totp.OtpAuthUri(SignInFlow.Issuer, "josh", secret);
        var longUri = Totp.OtpAuthUri(SignInFlow.Issuer, LongName[..AdminNames.MaxLength], secret);
        var shortCode = QrCode.Encode(shortUri);
        var longCode = QrCode.Encode(longUri);

        Assert.Equal(shortUri, Decode(shortCode));
        Assert.Equal(longUri, Decode(longCode));
        Assert.True(longCode.Version > shortCode.Version, $"version {longCode.Version} for the long name, {shortCode.Version} for the short");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    public void Every_mask_decodes(int mask)
    {
        var uri = Totp.OtpAuthUri(SignInFlow.Issuer, "josh", Totp.NewSecret());

        Assert.Equal(uri, Decode(QrCode.Encode(uri, mask)));
    }

    [Theory]
    [InlineData(300)]
    [InlineData(1500)]
    public void Large_codes_with_many_blocks_decode(int length)
    {
        var text = string.Concat(Enumerable.Range(0, length).Select(i => (char)('a' + i * 7 % 26)));
        var code = QrCode.Encode(text);

        Assert.Equal(text, Decode(code));
    }

    private static string Decode(QrCode code)
    {
        var matrix = new BitMatrix(code.Size);
        for (var y = 0; y < code.Size; y++)
        {
            for (var x = 0; x < code.Size; x++)
            {
                matrix[x, y] = code[x, y];
            }
        }

        return new Decoder().decode(matrix, null)?.Text ?? "(no decode)";
    }
}
