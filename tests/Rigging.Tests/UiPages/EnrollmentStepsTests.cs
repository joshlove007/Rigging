using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Rigging.Web.Auth;
using Rigging.Web.Components.SignInAdmin;
using Rigging.Web.Hosting;

namespace Rigging.Tests.UiPages;

/// <summary>Where the enrollment code dialog sends a new admin to sign in.</summary>
public sealed class EnrollmentStepsTests
{
    private sealed class Opened : NavigationManager
    {
        public Opened() => Initialize("http://192.168.1.10:8080/", "http://192.168.1.10:8080/settings/users");
    }

    [Theory]
    [InlineData("https://rigging.example.com", "any", "https://rigging.example.com/", false)]
    [InlineData("https://rigging.example.com", "192.168.0.0/16", "https://rigging.example.com/", true)]
    [InlineData("", "192.168.0.0/16", "http://192.168.1.10:8080/", true)]
    public async Task The_new_admin_is_sent_to_the_public_address(string publicUrl, string localNetworks, string address, bool homeOnly)
    {
        await using var root = new RiggingFactory();
        await using var factory = root.WithWebHostBuilder(b =>
            b.UseSetting(PublicUrl.Setting, publicUrl).UseSetting("Rigging:SignIn:LocalNetworks", localNetworks));
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<NavigationManager, Opened>();
        services.AddSingleton(factory.Services.GetRequiredService<PublicUrl>());
        services.AddSingleton(factory.Services.GetRequiredService<SignInSettings>());
        await using var provider = services.BuildServiceProvider();
        await using var renderer = new HtmlRenderer(provider, provider.GetRequiredService<ILoggerFactory>());

        var html = await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<EnrollmentSteps>()).ToHtmlString());

        Assert.Contains($">{address}</code>", html, StringComparison.Ordinal);
        Assert.Equal(homeOnly, html.Contains("works only from your home network", StringComparison.Ordinal));
    }
}
