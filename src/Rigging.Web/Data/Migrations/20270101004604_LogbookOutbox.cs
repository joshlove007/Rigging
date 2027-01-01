using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Rigging.Web.Data.Migrations;

/// <inheritdoc />
public partial class _20270101004604_LogbookOutbox : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "LogbookOutbox",
            columns: table => new
            {
                Id = table.Column<long>(type: "INTEGER", nullable: false)
                    .Annotation("Sqlite:Autoincrement", true),
                EventId = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                Type = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                Severity = table.Column<string>(type: "TEXT", maxLength: 8, nullable: false),
                Critical = table.Column<string>(type: "TEXT", maxLength: 16, nullable: true),
                Time = table.Column<long>(type: "INTEGER", nullable: false),
                EnqueuedAt = table.Column<long>(type: "INTEGER", nullable: false),
                Body = table.Column<byte[]>(type: "BLOB", nullable: false),
                KeyId = table.Column<string>(type: "TEXT", maxLength: 22, nullable: true),
                Signature = table.Column<string>(type: "TEXT", maxLength: 160, nullable: true),
                Hold = table.Column<int>(type: "INTEGER", nullable: false),
                Released = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_LogbookOutbox", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_LogbookOutbox_EventId",
            table: "LogbookOutbox",
            column: "EventId",
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "LogbookOutbox");
    }
}
