using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Rigging.Web.Auth;
using Rigging.Web.Data;

namespace Rigging.Tests.WebAuth;

/// <summary>Admins, sessions and form posts for the sign-in tests.</summary>
internal static partial class WebAuthSupport
{
    public const string Password = "correct horse battery staple";

    public static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>A client on https://localhost (so cookies are <c>__Host-</c>) that doesn't follow redirects.</summary>
    public static HttpClient Client(RiggingFactory factory, bool cookies = true) => factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = false,
        HandleCookies = cookies,
    });

    public static async Task<(Admin Admin, byte[] Secret)> CreateAdminAsync(WebApplicationFactory<Program> factory, string name, bool withTotp = true)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var protector = scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>().CreateProtector(SignInFlow.TotpPurpose);
        var secret = Totp.NewSecret();
        var admin = new Admin
        {
            UserName = name,
            PasswordHash = AdminPasswords.Hash(Password),
            CreatedAt = DateTimeOffset.UtcNow,
            CredentialStamp = CredentialStamps.New(),
            TotpSecretProtected = withTotp ? protector.Protect(Totp.ToBase32(secret)) : null,
        };
        db.Admins.Add(admin);
        await db.SaveChangesAsync(Ct);
        return (admin, secret);
    }

    /// <summary>Gives the admin a fresh enrollment code, as <c>admin approve</c> or <c>reset-totp</c> would, and returns it.</summary>
    public static Task<string> IssueEnrollmentCodeAsync(WebApplicationFactory<Program> factory, string name) =>
        WithDbAsync(factory, async db =>
        {
            var admin = await db.Admins.SingleAsync(a => a.UserName == name, Ct);
            var code = EnrollmentCodes.Issue(admin, DateTimeOffset.UtcNow);
            await db.SaveChangesAsync(Ct);
            return code;
        });

    /// <summary>Adds a session row directly and returns its cookie token.</summary>
    public static async Task<string> AddSessionAsync(WebApplicationFactory<Program> factory, int adminId, Action<AdminSession>? change = null)
    {
        var token = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
        var now = DateTimeOffset.UtcNow;
        var session = new AdminSession
        {
            Id = AdminSessions.HashToken(token),
            AdminId = adminId,
            CreatedAt = now,
            LastSeenAt = now,
            ExpiresAt = now + AdminSessions.IdleTimeout,
        };
        change?.Invoke(session);
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        db.AdminSessions.Add(session);
        await db.SaveChangesAsync(Ct);
        return token;
    }

    public static async Task<T> WithDbAsync<T>(WebApplicationFactory<Program> factory, Func<RiggingDb, Task<T>> action)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<RiggingDb>());
    }

    /// <summary>GET with only the session cookie.</summary>
    public static Task<HttpResponseMessage> GetWithSessionAsync(HttpClient client, string path, string token)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Cookie", $"__Host-rigging={token}");
        return client.SendAsync(request, Ct);
    }

    /// <summary>
    /// Loads <paramref name="path"/> (unless <paramref name="page"/> is the page already loaded), then posts its Blazor form
    /// <paramref name="formName"/> with its antiforgery token and hidden fields.
    /// </summary>
    public static async Task<HttpResponseMessage> PostFormAsync(
        HttpClient client, string path, string formName, Dictionary<string, string> fields, string? page = null)
    {
        page ??= await client.GetStringAsync(new Uri(path, UriKind.Relative), Ct);
        var form = new Dictionary<string, string>(fields)
        {
            ["_handler"] = formName,
            ["__RequestVerificationToken"] = AntiforgeryField().Match(page).Groups[1].Value,
        };
        foreach (var (name, value) in HiddenFields(page))
        {
            form.TryAdd(name, value);
        }

        using var content = new FormUrlEncodedContent(form);
        return await client.PostAsync(new Uri(path, UriKind.Relative), content, Ct);
    }

    public static string CodeNow(byte[] secret, int stepOffset = 0) => Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow) + stepOffset);

    /// <summary>Password then code; returns the response to the code post.</summary>
    public static async Task<HttpResponseMessage> SignInAsync(HttpClient client, string name, byte[] secret, string? code = null)
    {
        using var password = await PostFormAsync(client, SignInPaths.SignIn, "signin", new() { ["UserName"] = name, ["Password"] = Password });
        Assert.Equal(HttpStatusCode.Redirect, password.StatusCode);
        Assert.Equal(SignInPaths.Code, password.Headers.Location?.OriginalString);
        return await PostFormAsync(client, SignInPaths.Code, "signin-code", new() { ["Code"] = code ?? CodeNow(secret) });
    }

    /// <summary>Posts to a minimal API form endpoint as the given session, with a valid antiforgery token for it.</summary>
    public static async Task<HttpResponseMessage> PostAsAdminAsync(WebApplicationFactory<Program> factory, HttpClient client, string path, Admin admin, string token)
    {
        var antiforgery = factory.Services.GetRequiredService<IAntiforgery>();
        var cookieName = factory.Services.GetRequiredService<IOptions<AntiforgeryOptions>>().Value.Cookie.Name;
        var http = new DefaultHttpContext
        {
            RequestServices = factory.Services,
            User = AdminClaims.Principal(admin.Id, admin.UserName, AdminSessions.HashToken(token), AdminSessionHandler.SchemeName),
        };
        var tokens = antiforgery.GetAndStoreTokens(http);

        var request = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { [tokens.FormFieldName] = tokens.RequestToken! }),
        };
        request.Headers.Add("Cookie", $"__Host-rigging={token}; {cookieName}={tokens.CookieToken}");
        // As a browser says for a form posted from a page at the top level.
        request.Headers.Add("Sec-Fetch-Dest", "document");
        return await client.SendAsync(request, Ct);
    }

    private static IEnumerable<(string Name, string Value)> HiddenFields(string page) =>
        HiddenField().Matches(page).Select(m => (m.Groups[1].Value, WebUtility.HtmlDecode(m.Groups[2].Value)));

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryField();

    [GeneratedRegex("<input type=\"hidden\" name=\"(\\w+)\" value=\"([^\"]*)\"")]
    private static partial Regex HiddenField();
}
