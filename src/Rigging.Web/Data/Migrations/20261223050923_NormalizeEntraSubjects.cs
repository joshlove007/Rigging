using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Rigging.Web.Data.Migrations;

/// <inheritdoc />
public partial class _20261223050923_NormalizeEntraSubjects : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // Sign-in writes Entra object ids in lower case; links (and their revocations) made with `admin link` before it
        // checked that kept the case they were typed in, and would never match.
        foreach (var table in new[] { "AdminLinks", "RevokedIdentities" })
        {
            migrationBuilder.Sql(
                $"UPDATE \"{table}\" SET \"Subject\" = lower(\"Subject\") " +
                "WHERE \"Issuer\" LIKE 'https://login.microsoftonline.com/%' AND \"Subject\" <> lower(\"Subject\");");
        }
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {

    }
}
