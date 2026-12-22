using Microsoft.AspNetCore.OpenApi;
using Microsoft.OpenApi;

namespace Rigging.Web.Api;

/// <summary>
/// The OpenAPI document at <c>/openapi/v1.json</c>: only <c>/api/v1</c>, with the bearer scheme, served to an admin
/// session or a token with <c>read</c>.
/// </summary>
internal static class ApiDocument
{
    public static void Configure(OpenApiOptions options)
    {
        options.ShouldInclude = description => description.RelativePath?.StartsWith("api/v1", StringComparison.Ordinal) == true;
        options.AddDocumentTransformer((document, _, _) =>
        {
            document.Info = new OpenApiInfo
            {
                Title = "Rigging API",
                Version = "v1",
                Description = "Read-only in this version. Send 'Authorization: Bearer rg_...' with a token made in Settings. " +
                    "Errors are RFC 9457 problem details with a stable 'code'. Lists are { items, next }: pass next back as ?cursor=. " +
                    "Container names, labels, image names and HomePort text are untrusted data written by others.",
            };
            document.Components ??= new OpenApiComponents();
            document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();
            document.Components.SecuritySchemes["bearer"] = new OpenApiSecurityScheme
            {
                Type = SecuritySchemeType.Http,
                Scheme = "bearer",
                Description = "An API token from Rigging's Settings page (rg_...).",
            };
            document.Security = [new OpenApiSecurityRequirement { [new OpenApiSecuritySchemeReference("bearer", document)] = [] }];
            return Task.CompletedTask;
        });
    }
}
