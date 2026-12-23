using System.Net;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Tests.WebAuth;
using Rigging.Web.Auth;
using Rigging.Web.Auth.Ldap;
using Rigging.Web.Data;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.SignInR2;

/// <summary>LDAP sign-in set up in Settings, against a fake directory.</summary>
public sealed class LdapSignInTests
{
    private const string PiaDn = "CN=Pia,OU=People,DC=example,DC=com";

    [Fact]
    public async Task A_directory_person_in_the_admin_group_waits_for_approval_then_goes_on_to_two_factor()
    {
        await using var root = new RiggingFactory();
        var directory = new FakeDirectory();
        await using var app = root.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton<LdapGateway>(directory)));
        using var client = app.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        var store = app.Services.GetRequiredService<SignInProviderStore>();
        var ldap = app.Services.GetRequiredService<SignInSettings>().Ldap with
        {
            Enabled = true,
            Hosts = ["ldap://dc.example.com"],
            BaseDn = "DC=example,DC=com",
            BindUsername = "svc@example.com",
            GroupMappings = new Dictionary<string, string> { ["CN=Rigging-Admins, DC=Example,DC=com"] = "admin" },
        };
        Assert.Contains("LDAPS", await store.SaveLdapAsync(ldap, "svc-pass", "admin test", null, Ct), StringComparison.Ordinal);
        ldap = ldap with { Hosts = ["ldaps://dc.example.com"] };
        Assert.Null(await store.SaveLdapAsync(ldap, "svc-pass", "admin test", null, Ct));
        // The stored password doesn't follow to another server.
        Assert.Contains("again", await store.SaveLdapAsync(
            app.Services.GetRequiredService<SignInSettings>().Ldap with { Hosts = ["ldaps://other.example.com"] }, null, "admin test", null, Ct), StringComparison.Ordinal);

        using (var wrong = await PostFormAsync(client, "/signin", "signin", new() { ["UserName"] = "pia", ["Password"] = "not it" }))
        {
            Assert.Equal(HttpStatusCode.OK, wrong.StatusCode);
        }

        using (var first = await PostFormAsync(client, "/signin", "signin", new() { ["UserName"] = "pia", ["Password"] = "pia-pass" }))
        {
            Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        }

        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var pia = await db.Admins.SingleAsync(Ct);
            Assert.Equal(("pia", AdminOrigins.Ldap, AdminStatuses.Pending), (pia.UserName, pia.Origin, pia.Status));
            pia.Status = AdminStatuses.Active;
            await db.SaveChangesAsync(Ct);
        }

        using var approved = await PostFormAsync(client, "/signin", "signin", new() { ["UserName"] = "pia", ["Password"] = "pia-pass" });
        Assert.Equal(SignInPaths.Setup, approved.Headers.Location?.OriginalString);
    }

    private sealed class FakeDirectory : LdapGateway
    {
        public override Task<LdapBindResult> BindAsync(LdapSettings settings, string name, string password, LdapLookup? lookup, CancellationToken cancellationToken)
        {
            if ((name, password) is not (("svc@example.com", "svc-pass") or (PiaDn, "pia-pass")))
            {
                return Task.FromResult(new LdapBindResult(LdapBindStatus.InvalidCredentials));
            }

            var person = lookup is { LoginName: "pia" }
                ? new LdapPerson(null, null, null, Dn: PiaDn, DirectoryObjectId: new Guid("0f4e2a77-0000-4000-8000-0000000000cc"),
                    Values: new Dictionary<string, string[]> { ["sAMAccountName"] = ["pia"] },
                    Groups: new LdapGroups([new LdapGroup("CN=Rigging-Admins,DC=example,DC=com", ["Rigging-Admins"])]))
                : null;
            return Task.FromResult(new LdapBindResult(LdapBindStatus.Ok, Person: person));
        }
    }
}
