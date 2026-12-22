using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Rigging.Web.Data.Migrations;

/// <inheritdoc />
public partial class _20261222120836_PairingCodePublicId : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "PublicId",
            table: "PairingCodes",
            type: "TEXT",
            maxLength: 8,
            nullable: true);

        // Codes made before this stored "id:hash" in CodeHash. Move the id into its own column, and where old unused
        // codes share an id, keep it only on the newest so the unique index can be built (the older ones were hidden
        // by it anyway).
        migrationBuilder.Sql("""
            UPDATE "PairingCodes"
            SET "PublicId" = substr("CodeHash", 1, 4), "CodeHash" = substr("CodeHash", 6)
            WHERE instr("CodeHash", ':') = 5;
            """);
        migrationBuilder.Sql("""
            UPDATE "PairingCodes" SET "PublicId" = NULL
            WHERE "PublicId" IS NOT NULL AND "UsedAt" IS NULL AND "Id" NOT IN (
                SELECT max("Id") FROM "PairingCodes"
                WHERE "PublicId" IS NOT NULL AND "UsedAt" IS NULL
                GROUP BY "PublicId");
            """);

        migrationBuilder.CreateIndex(
            name: "IX_PairingCodes_PublicId",
            table: "PairingCodes",
            column: "PublicId",
            unique: true,
            filter: "\"PublicId\" IS NOT NULL AND \"UsedAt\" IS NULL");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex(
            name: "IX_PairingCodes_PublicId",
            table: "PairingCodes");

        migrationBuilder.DropColumn(
            name: "PublicId",
            table: "PairingCodes");
    }
}
