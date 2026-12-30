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

    private static readonly byte[] Pixel = Convert.FromBase64String(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=");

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

        string saved;
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var pia = await db.Admins.SingleAsync(Ct);
            Assert.Equal(("pia", AdminOrigins.Ldap, AdminStatuses.Pending), (pia.UserName, pia.Origin, pia.Status));
            // The directory's name and thumbnailPhoto come with the account.
            Assert.Equal("Pia Persson", pia.DisplayName);
            pia.Status = AdminStatuses.Active;
            await db.SaveChangesAsync(Ct);
            var (viewer, _) = await CreateAdminAsync(root, "viewer");
            var token = await AddSessionAsync(root, viewer.Id);
            using var picture = await GetWithSessionAsync(app.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false }), "/avatars/" + pia.Picture, token);
            Assert.Equal("image/png", picture.Content.Headers.ContentType?.MediaType);
            Assert.Equal(Pixel, await picture.Content.ReadAsByteArrayAsync(Ct));
            saved = pia.Picture!;
        }

        using (var anonymous = app.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false }))
        {
            using var refused = await anonymous.GetAsync(new Uri("/avatars/" + saved, UriKind.Relative), Ct);
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }

        using var approved = await PostFormAsync(client, "/signin", "signin", new() { ["UserName"] = "pia", ["Password"] = "pia-pass" });
        Assert.Equal(SignInPaths.Setup, approved.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Direct_bind_auto_create_off_and_directory_only()
    {
        await using var root = new RiggingFactory();
        var directory = new FakeDirectory();
        await using var app = root.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton<LdapGateway>(directory)));
        using var client = app.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        var store = app.Services.GetRequiredService<SignInProviderStore>();
        var ldap = app.Services.GetRequiredService<SignInSettings>().Ldap with
        {
            Enabled = true,
            Hosts = ["ldaps://dc.example.com"],
            BaseDn = "DC=example,DC=com",
            UserSuffix = "@example.com",
            DirectoryOnly = true,
            AutoCreate = false,
            GroupMappings = new Dictionary<string, string> { ["Rigging-Admins"] = "admin" },
        };
        Assert.Null(await store.SaveLdapAsync(ldap, null, "admin test", null, Ct));
        var (local, _) = await CreateAdminAsync(root, "breakglass");

        using (await PostFormAsync(client, "/signin", "signin", new() { ["UserName"] = "pia", ["Password"] = "pia-pass" }))
        {
        }

        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            Assert.False(await db.Admins.AnyAsync(a => a.UserName == "pia", Ct));
            var verified = scope.ServiceProvider.GetRequiredService<DirectorySignIn>();
            var settings = app.Services.GetRequiredService<SignInSettings>().Ldap;
            Assert.Null((await verified.VerifyAsync(settings, "pia@example.com", "pia-pass", Ct)).Person);
            Assert.NotNull((await verified.VerifyAsync(settings, "pia", "pia-pass", Ct)).Person);
        }

        // Directory only: the local password works only while the directory can't be reached.
        using (var refused = await PostFormAsync(client, "/signin", "signin", new() { ["UserName"] = local.UserName, ["Password"] = Password }))
        {
            Assert.Equal(HttpStatusCode.OK, refused.StatusCode);
        }

        directory.Down = true;
        app.Services.GetRequiredService<LdapFailures>().Probed = null;
        using var breakGlass = await PostFormAsync(client, "/signin", "signin", new() { ["UserName"] = local.UserName, ["Password"] = Password });
        Assert.Equal(HttpStatusCode.Redirect, breakGlass.StatusCode);
    }

    private sealed class FakeDirectory : LdapGateway
    {
        public bool Down { get; set; }

        public override Task<LdapBindResult> BindAsync(LdapSettings settings, string name, string password, LdapLookup? lookup, CancellationToken cancellationToken)
        {
            if (Down)
            {
                return Task.FromResult(new LdapBindResult(LdapBindStatus.Unreachable));
            }

            if (name.Length == 0)
            {
                return Task.FromResult(new LdapBindResult(LdapBindStatus.Ok, Server: "dc.example.com"));
            }

            if ((name, password) is not (("svc@example.com", "svc-pass") or (PiaDn, "pia-pass") or ("pia@example.com", "pia-pass")))
            {
                return Task.FromResult(new LdapBindResult(LdapBindStatus.InvalidCredentials));
            }

            var person = lookup is { LoginName: "pia" }
                ? new LdapPerson(null, "Pia Persson", Pixel, PhotoRead: true, Dn: PiaDn, DirectoryObjectId: new Guid("0f4e2a77-0000-4000-8000-0000000000cc"),
                    Values: new Dictionary<string, string[]> { ["sAMAccountName"] = ["pia"] },
                    Groups: new LdapGroups([new LdapGroup("CN=Rigging-Admins,DC=example,DC=com", ["Rigging-Admins"])]))
                : null;
            return Task.FromResult(new LdapBindResult(LdapBindStatus.Ok, Person: person));
        }
    }
}
