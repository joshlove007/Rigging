// Rigging's control plane: the web UI, API and Dock app. It holds no host rights; see docs/design.md.
using Rigging.Web;
using Rigging.Web.Data;
using Rigging.Web.HomePort;

if (args.Contains("--healthcheck"))
{
    return await HealthCheck.RunAsync(args);
}

if (Rigging.Web.Auth.AdminCli.Matches(args)) return await Rigging.Web.Auth.AdminCli.RunAsync(args);

var builder = WebApplication.CreateBuilder(args);
builder.AddRiggingData();
builder.Services.AddHomePortClient();
builder.AddAgents();
builder.AddStatus();
builder.AddRiggingWeb();
builder.AddRiggingApi();

var app = builder.Build();
await app.MigrateAsync();
app.UseRiggingWeb();
app.MapAgents();
app.MapRiggingApi();

app.MapGet("/healthz", () => Results.Text("ok")).AllowAnonymous();

await app.RunAsync();
return 0;
