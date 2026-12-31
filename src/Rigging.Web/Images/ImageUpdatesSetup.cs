namespace Rigging.Web.Images;

/// <summary>Update detection for images: <c>builder.AddImageUpdates()</c> in Program.cs.</summary>
internal static class ImageUpdatesSetup
{
    public static void AddImageUpdates(this WebApplicationBuilder builder)
    {
        builder.Services.AddSingleton<ImageUpdates>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<ImageUpdates>());
    }
}
