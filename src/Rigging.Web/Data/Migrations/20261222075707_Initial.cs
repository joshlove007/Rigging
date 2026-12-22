using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Rigging.Web.Data.Migrations;

/// <inheritdoc />
public partial class _20261222075707_Initial : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "AdminSessions",
            columns: table => new
            {
                Id = table.Column<string>(type: "TEXT", nullable: false),
                AdminId = table.Column<int>(type: "INTEGER", nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                LastSeenAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                ExpiresAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                RevokedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                UserAgent = table.Column<string>(type: "TEXT", nullable: true),
                Address = table.Column<string>(type: "TEXT", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AdminSessions", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Admins",
            columns: table => new
            {
                Id = table.Column<int>(type: "INTEGER", nullable: false)
                    .Annotation("Sqlite:Autoincrement", true),
                UserName = table.Column<string>(type: "TEXT", nullable: false),
                PasswordHash = table.Column<string>(type: "TEXT", nullable: false),
                TotpSecretProtected = table.Column<string>(type: "TEXT", nullable: true),
                LastTotpStep = table.Column<long>(type: "INTEGER", nullable: true),
                CreatedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                LastSignInAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                Disabled = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Admins", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Audit",
            columns: table => new
            {
                Id = table.Column<long>(type: "INTEGER", nullable: false)
                    .Annotation("Sqlite:Autoincrement", true),
                At = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                Actor = table.Column<string>(type: "TEXT", nullable: false),
                Action = table.Column<string>(type: "TEXT", nullable: false),
                Details = table.Column<string>(type: "TEXT", nullable: true),
                Address = table.Column<string>(type: "TEXT", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Audit", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Hosts",
            columns: table => new
            {
                Id = table.Column<string>(type: "TEXT", nullable: false),
                Name = table.Column<string>(type: "TEXT", nullable: false),
                AgentSigningKey = table.Column<string>(type: "TEXT", nullable: false),
                AgentSealingKey = table.Column<string>(type: "TEXT", nullable: true),
                Fingerprint = table.Column<string>(type: "TEXT", nullable: false),
                PairedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                LastSeenAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                AgentVersion = table.Column<string>(type: "TEXT", nullable: true),
                Removed = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Hosts", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Inventories",
            columns: table => new
            {
                HostId = table.Column<string>(type: "TEXT", nullable: false),
                TakenAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                SnapshotJson = table.Column<string>(type: "TEXT", nullable: false),
                HostFactsJson = table.Column<string>(type: "TEXT", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Inventories", x => x.HostId);
            });

        migrationBuilder.CreateTable(
            name: "PairingCodes",
            columns: table => new
            {
                Id = table.Column<int>(type: "INTEGER", nullable: false)
                    .Annotation("Sqlite:Autoincrement", true),
                CodeHash = table.Column<string>(type: "TEXT", nullable: false),
                HostName = table.Column<string>(type: "TEXT", nullable: false),
                CreatedByAdminId = table.Column<int>(type: "INTEGER", nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                ExpiresAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                UsedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                FailedAttempts = table.Column<int>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_PairingCodes", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Settings",
            columns: table => new
            {
                Key = table.Column<string>(type: "TEXT", nullable: false),
                Value = table.Column<string>(type: "TEXT", nullable: true),
                ProtectedValue = table.Column<string>(type: "TEXT", nullable: true),
                UpdatedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Settings", x => x.Key);
            });

        migrationBuilder.CreateIndex(
            name: "IX_AdminSessions_AdminId",
            table: "AdminSessions",
            column: "AdminId");

        migrationBuilder.CreateIndex(
            name: "IX_Admins_UserName",
            table: "Admins",
            column: "UserName",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_Audit_At",
            table: "Audit",
            column: "At");

        migrationBuilder.CreateIndex(
            name: "IX_Hosts_Name",
            table: "Hosts",
            column: "Name",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_PairingCodes_CodeHash",
            table: "PairingCodes",
            column: "CodeHash",
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "AdminSessions");

        migrationBuilder.DropTable(
            name: "Admins");

        migrationBuilder.DropTable(
            name: "Audit");

        migrationBuilder.DropTable(
            name: "Hosts");

        migrationBuilder.DropTable(
            name: "Inventories");

        migrationBuilder.DropTable(
            name: "PairingCodes");

        migrationBuilder.DropTable(
            name: "Settings");
    }
}
