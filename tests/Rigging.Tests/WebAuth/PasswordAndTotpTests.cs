using Rigging.Web.Auth;

namespace Rigging.Tests.WebAuth;

public sealed class PasswordAndTotpTests
{
    [Fact]
    public void Password_hash_has_the_versioned_format_and_verifies()
    {
        var hash = AdminPasswords.Hash("correct horse battery staple");

        var parts = hash.Split('$');
        Assert.Equal("pbkdf2-sha256", parts[0]);
        Assert.Equal("600000", parts[1]);
        Assert.Equal(16, Convert.FromBase64String(parts[2]).Length);
        Assert.Equal(32, Convert.FromBase64String(parts[3]).Length);
        Assert.True(AdminPasswords.Verify("correct horse battery staple", hash));
        Assert.False(AdminPasswords.Verify("correct horse battery stapler", hash));
        Assert.NotEqual(hash, AdminPasswords.Hash("correct horse battery staple"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("pbkdf2-sha256$600000$notbase64$notbase64")]
    [InlineData("md5$1$AAAA$AAAA")]
    [InlineData("pbkdf2-sha256$-1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAA==")]
    public void Malformed_hashes_never_verify(string stored) => Assert.False(AdminPasswords.Verify("anything at all", stored));

    [Fact]
    public void Only_the_exact_salt_digest_and_iteration_sizes_verify()
    {
        const string password = "correct horse battery staple";
        var parts = AdminPasswords.Hash(password).Split('$');
        var salt = Convert.FromBase64String(parts[2]);
        var digest = Convert.FromBase64String(parts[3]);
        string Record(string iterations, byte[] s, byte[] d) => $"pbkdf2-sha256${iterations}${Convert.ToBase64String(s)}${Convert.ToBase64String(d)}";

        Assert.True(AdminPasswords.Verify(password, Record("600000", salt, digest)));
        // A digest cut short would match a shorter derivation of the same password; it must not.
        Assert.False(AdminPasswords.Verify(password, Record("600000", salt, digest[..16])));
        Assert.False(AdminPasswords.Verify(password, Record("600000", salt, digest[..1])));
        Assert.False(AdminPasswords.Verify(password, Record("600000", salt[..8], digest)));
        Assert.False(AdminPasswords.Verify(password, Record("1000", salt, digest)));
        Assert.False(AdminPasswords.Verify(password, Record("0600000", salt, digest)));
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("wrong password", true)]
    [InlineData("anything at all", false)]
    [InlineData(null, false)]
    public void Every_check_costs_exactly_one_derivation(string? password, bool wellFormedRecord)
    {
        var stored = wellFormedRecord ? AdminPasswords.Hash("correct horse battery staple") : "pbkdf2-sha256$600000$AAAA$AA==";

        AdminPasswords.DerivationsOnThisThread = 0;
        AdminPasswords.Verify(password, stored);
        Assert.Equal(1, AdminPasswords.DerivationsOnThisThread);

        AdminPasswords.DerivationsOnThisThread = 0;
        AdminPasswords.VerifyDecoy(password);
        Assert.Equal(1, AdminPasswords.DerivationsOnThisThread);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("eleven char", false)]
    [InlineData("twelve chars", true)]
    public void Passwords_need_twelve_characters(string? password, bool ok) => Assert.Equal(ok, AdminPasswords.Problem(password) is null);

    // RFC 6238 appendix B, SHA-1, key "12345678901234567890".
    [Theory]
    [InlineData(59L, "94287082")]
    [InlineData(1111111109L, "07081804")]
    [InlineData(1111111111L, "14050471")]
    [InlineData(1234567890L, "89005924")]
    [InlineData(2000000000L, "69279037")]
    [InlineData(20000000000L, "65353130")]
    public void Totp_matches_the_rfc_6238_vectors(long unixTime, string expected)
    {
        var key = "12345678901234567890"u8.ToArray();
        var step = Totp.StepAt(DateTimeOffset.FromUnixTimeSeconds(unixTime));

        Assert.Equal(expected, Totp.Code(key, step, digits: 8));
        Assert.Equal(expected[2..], Totp.Code(key, step));
        Assert.Equal(step, Totp.Match(key, expected[2..], DateTimeOffset.FromUnixTimeSeconds(unixTime), null));
    }

    [Fact]
    public void Totp_accepts_one_step_either_side_and_never_the_same_step_twice()
    {
        var key = Totp.NewSecret();
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var step = Totp.StepAt(now);

        Assert.Equal(step - 1, Totp.Match(key, Totp.Code(key, step - 1), now, null));
        Assert.Equal(step + 1, Totp.Match(key, Totp.Code(key, step + 1), now, null));
        Assert.Null(Totp.Match(key, Totp.Code(key, step - 2), now, null));
        Assert.Null(Totp.Match(key, Totp.Code(key, step), now, lastUsedStep: step));
        Assert.Null(Totp.Match(key, Totp.Code(key, step - 1), now, lastUsedStep: step));
        Assert.Null(Totp.Match(key, "12345", now, null));
    }

    [Fact]
    public void Base32_round_trips_the_secret()
    {
        var key = Totp.NewSecret();

        Assert.Equal(key, Totp.FromBase32(Totp.ToBase32(key)));
        Assert.Equal(32, Totp.ToBase32(key).Length);
    }
}
