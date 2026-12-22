// Rigging's control plane: the web UI, API and Dock app. It holds no host rights; see docs/design.md.
using Rigging.Web;
using Rigging.Web.Data;
using Rigging.Web.HomePort;

if (args.Contains("--healthcheck"))
{
    return await HealthCheck.RunAsync(args);
}

var builder = WebApplication.CreateBuilder(args);
builder.AddRiggingData();
builder.Services.AddHomePortClient();
builder.AddAgents();

var app = builder.Build();
await app.MigrateAsync();
app.MapAgents();

app.MapGet("/healthz", () => Results.Text("ok"));
app.MapGet("/", () => Results.Text(
    "Rigging: wiring for your own cloud. Nothing to see yet; the design is at https://github.com/joshlove007/Rigging/blob/main/docs/design.md"));

await app.RunAsync();
return 0;
