using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Rigging.Web.Data.Migrations;

/// <inheritdoc />
public partial class _20261230005316_AdminProfiles : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "DisplayName",
            table: "Admins",
            type: "TEXT",
            maxLength: 128,
            nullable: true);

        migrationBuilder.AddColumn<bool>(
            name: "DisplayNameChosen",
            table: "Admins",
            type: "INTEGER",
            nullable: false,
            defaultValue: false);

        migrationBuilder.AddColumn<string>(
            name: "Email",
            table: "Admins",
            type: "TEXT",
            maxLength: 254,
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "Picture",
            table: "Admins",
            type: "TEXT",
            maxLength: 64,
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "DisplayName",
            table: "Admins");

        migrationBuilder.DropColumn(
            name: "DisplayNameChosen",
            table: "Admins");

        migrationBuilder.DropColumn(
            name: "Email",
            table: "Admins");

        migrationBuilder.DropColumn(
            name: "Picture",
            table: "Admins");
    }
}
