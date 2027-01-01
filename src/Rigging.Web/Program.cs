// Rigging's control plane: the web UI, API and Dock app. It holds no host rights; see docs/design.md.
using Rigging.Web;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.HomePort;
using Rigging.Web.Images;
using Rigging.Web.Hosting;
using Rigging.Web.Wiring;

if (args.Contains("--healthcheck"))
{
    return await HealthCheck.RunAsync(args);
}

if (Rigging.Web.Auth.AdminCli.Matches(args)) return await StartupErrors.RunAsync(() => Rigging.Web.Auth.AdminCli.RunAsync(args));

var builder = WebApplication.CreateBuilder(args);
if (!await StartupErrors.TryAsync(builder.AddRiggingData)) return 1;
builder.Services.AddHomePortClient();
builder.Services.AddWiring();
builder.AddAgents();
builder.AddStatus();
builder.Services.AddEngine();
builder.AddExpiry();
builder.AddCertificates();
builder.AddBackups();
builder.AddAlerts();
builder.AddLogbook();
builder.AddImageUpdates();
builder.AddRiggingWeb();
builder.AddRiggingApi();

var app = builder.Build();
await app.MigrateAsync();
await app.LoadSignInProvidersAsync();
await app.LoadHostingSettingsAsync();
app.UseRiggingWeb();
app.MapAgents();
app.MapRiggingApi();

app.MapGet("/healthz", () => Results.Text("ok")).AllowAnonymous();

await app.RunAsync();
return 0;
