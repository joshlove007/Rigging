using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Rigging.Web.Data.Migrations;

/// <inheritdoc />
public partial class _20261223003244_SignInR1 : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AlterColumn<string>(
            name: "PasswordHash",
            table: "Admins",
            type: "TEXT",
            nullable: true,
            oldClrType: typeof(string),
            oldType: "TEXT");

        migrationBuilder.AddColumn<long>(
            name: "AuthorizedUntil",
            table: "Admins",
            type: "INTEGER",
            nullable: true);

        migrationBuilder.AddColumn<long>(
            name: "DeauthorizedAt",
            table: "Admins",
            type: "INTEGER",
            nullable: true);

        migrationBuilder.AddColumn<long>(
            name: "EnrollmentCodeExpiresAt",
            table: "Admins",
            type: "INTEGER",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "EnrollmentCodeHash",
            table: "Admins",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<long>(
            name: "GraceUsedAt",
            table: "Admins",
            type: "INTEGER",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "Origin",
            table: "Admins",
            type: "TEXT",
            maxLength: 64,
            nullable: false,
            defaultValue: "local");

        migrationBuilder.AddColumn<string>(
            name: "Status",
            table: "Admins",
            type: "TEXT",
            maxLength: 16,
            nullable: false,
            defaultValue: "active");

        migrationBuilder.AddColumn<long>(
            name: "CheckedAt",
            table: "AdminSessions",
            type: "INTEGER",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "IdTokenProtected",
            table: "AdminSessions",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "Method",
            table: "AdminSessions",
            type: "TEXT",
            maxLength: 64,
            nullable: false,
            defaultValue: "password");

        migrationBuilder.AddColumn<string>(
            name: "ProviderIssuer",
            table: "AdminSessions",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "ProviderSid",
            table: "AdminSessions",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "SecondFactor",
            table: "AdminSessions",
            type: "TEXT",
            maxLength: 16,
            nullable: false,
            defaultValue: "totp");

        migrationBuilder.CreateTable(
            name: "AdminLinks",
            columns: table => new
            {
                Id = table.Column<int>(type: "INTEGER", nullable: false)
                    .Annotation("Sqlite:Autoincrement", true),
                AdminId = table.Column<int>(type: "INTEGER", nullable: false),
                Provider = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                Issuer = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                Subject = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                Grant = table.Column<string>(type: "TEXT", maxLength: 8, nullable: false),
                CreatedAt = table.Column<long>(type: "INTEGER", nullable: false),
                LastUsedAt = table.Column<long>(type: "INTEGER", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AdminLinks", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "RevokedIdentities",
            columns: table => new
            {
                Id = table.Column<int>(type: "INTEGER", nullable: false)
                    .Annotation("Sqlite:Autoincrement", true),
                Provider = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                Issuer = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                Subject = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                RevokedAt = table.Column<long>(type: "INTEGER", nullable: false),
                Kind = table.Column<string>(type: "TEXT", maxLength: 16, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_RevokedIdentities", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_AdminLinks_AdminId",
            table: "AdminLinks",
            column: "AdminId");

        migrationBuilder.CreateIndex(
            name: "IX_AdminLinks_Provider_Issuer_Subject",
            table: "AdminLinks",
            columns: new[] { "Provider", "Issuer", "Subject" },
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_RevokedIdentities_Provider_Issuer_Subject",
            table: "RevokedIdentities",
            columns: new[] { "Provider", "Issuer", "Subject" },
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "AdminLinks");

        migrationBuilder.DropTable(
            name: "RevokedIdentities");

        migrationBuilder.DropColumn(
            name: "AuthorizedUntil",
            table: "Admins");

        migrationBuilder.DropColumn(
            name: "DeauthorizedAt",
            table: "Admins");

        migrationBuilder.DropColumn(
            name: "EnrollmentCodeExpiresAt",
            table: "Admins");

        migrationBuilder.DropColumn(
            name: "EnrollmentCodeHash",
            table: "Admins");

        migrationBuilder.DropColumn(
            name: "GraceUsedAt",
            table: "Admins");

        migrationBuilder.DropColumn(
            name: "Origin",
            table: "Admins");

        migrationBuilder.DropColumn(
            name: "Status",
            table: "Admins");

        migrationBuilder.DropColumn(
            name: "CheckedAt",
            table: "AdminSessions");

        migrationBuilder.DropColumn(
            name: "IdTokenProtected",
            table: "AdminSessions");

        migrationBuilder.DropColumn(
            name: "Method",
            table: "AdminSessions");

        migrationBuilder.DropColumn(
            name: "ProviderIssuer",
            table: "AdminSessions");

        migrationBuilder.DropColumn(
            name: "ProviderSid",
            table: "AdminSessions");

        migrationBuilder.DropColumn(
            name: "SecondFactor",
            table: "AdminSessions");

        migrationBuilder.AlterColumn<string>(
            name: "PasswordHash",
            table: "Admins",
            type: "TEXT",
            nullable: false,
            defaultValue: "",
            oldClrType: typeof(string),
            oldType: "TEXT",
            oldNullable: true);
    }
}
