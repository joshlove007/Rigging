using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Rigging.Web.Data.Migrations;

/// <inheritdoc />
public partial class _20261222134806_ApiTokenAllowedNetworks : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "AllowedNetworks",
            table: "ApiTokens",
            type: "TEXT",
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "AllowedNetworks",
            table: "ApiTokens");
    }
}
