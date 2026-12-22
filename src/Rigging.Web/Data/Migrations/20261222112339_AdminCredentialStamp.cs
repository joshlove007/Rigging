using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Rigging.Web.Data.Migrations;

/// <inheritdoc />
public partial class _20261222112339_AdminCredentialStamp : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "CredentialStamp",
            table: "Admins",
            type: "TEXT",
            nullable: false,
            defaultValue: "");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "CredentialStamp",
            table: "Admins");
    }
}
