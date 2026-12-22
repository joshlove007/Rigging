// Rigging's control plane. For now it only proves the build, the image and the health check work; the design is in
// docs/design.md and features land after it's agreed.
using Rigging.Web;

if (args.Contains("--healthcheck"))
{
    return await HealthCheck.RunAsync(args);
}

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.MapGet("/healthz", () => Results.Text("ok"));
app.MapGet("/", () => Results.Text(
    "Rigging: wiring for your own cloud. Nothing to see yet; the design is at https://github.com/joshlove007/Rigging/blob/main/docs/design.md"));

await app.RunAsync();
return 0;
