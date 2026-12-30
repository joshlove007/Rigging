using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Rigging.Web.Data.Migrations;

/// <inheritdoc />
public partial class _20261230012109_LocalAccounts : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "RecoveryCodes",
            table: "Admins",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<int>(
            name: "RememberDays",
            table: "AdminSessions",
            type: "INTEGER",
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "RecoveryCodes",
            table: "Admins");

        migrationBuilder.DropColumn(
            name: "RememberDays",
            table: "AdminSessions");
    }
}
