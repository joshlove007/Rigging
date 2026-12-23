using System.Text.Json;
using Rigging.Web.Auth;

namespace Rigging.Tests.SignInR1;

/// <summary>The OwnWaters sign-in profile's <c>groupMapping</c> and <c>objectGuid</c> vectors (tests/vectors/README.md).</summary>
public sealed class ProfileVectorTests
{
    private static readonly JsonElement Vectors =
        JsonElement.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors", "ownwaters-sign-in-vectors.json")));

    public static TheoryData<string> GroupMappingCases =>
        [.. Vectors.GetProperty("groupMapping").GetProperty("cases").EnumerateArray().Select(c => c.GetProperty("name").GetString()!)];

    public static TheoryData<string> ObjectGuidCases =>
        [.. Vectors.GetProperty("objectGuid").EnumerateArray().Select(c => c.GetProperty("name").GetString()!)];

    [Fact]
    public void The_copy_is_profile_1_1()
    {
        Assert.Equal("suite-sign-in", Vectors.GetProperty("profile").GetString());
        Assert.Equal("1.1", Vectors.GetProperty("version").GetString());
    }

    [Theory]
    [MemberData(nameof(GroupMappingCases))]
    public void Group_mapping(string name)
    {
        var section = Vectors.GetProperty("groupMapping");
        var context = section.GetProperty("context");
        var testCase = section.GetProperty("cases").EnumerateArray().Single(c => c.GetProperty("name").GetString() == name);
        var issuer = testCase.TryGetProperty("issuer", out var i) ? i.GetString()! : context.GetProperty("defaultIssuer").GetString()!;
        var map = context.GetProperty("maps").GetProperty(issuer).EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
        var roleOrder = context.GetProperty("roleOrder").EnumerateArray().Select(r => r.GetString()!).ToList();
        var claims = testCase.GetProperty("claims").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone());

        var groups = GroupMapping.FromClaims(claims, "groups");
        var role = GroupMapping.Role(map, groups, roleOrder);

        var expect = testCase.GetProperty("expect");
        Assert.Equal(expect.GetProperty("role").ValueKind == JsonValueKind.Null ? null : expect.GetProperty("role").GetString(), role);
        Assert.Equal(expect.GetProperty("truncated").GetBoolean(), groups.Incomplete);
    }

    [Theory]
    [MemberData(nameof(ObjectGuidCases))]
    public void ObjectGuid_as_text(string name)
    {
        var testCase = Vectors.GetProperty("objectGuid").EnumerateArray().Single(c => c.GetProperty("name").GetString() == name);

        var text = ObjectGuids.ToText(Convert.FromHexString(testCase.GetProperty("bytes").GetString()!));

        Assert.Equal(testCase.GetProperty("text").GetString(), text);
    }
}
