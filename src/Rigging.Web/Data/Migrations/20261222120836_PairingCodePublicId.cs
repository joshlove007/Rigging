using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Rigging.Web.Data.Migrations;

/// <inheritdoc />
public partial class _20261222120836_PairingCodePublicId : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // Codes are found by their public id from now on, and two codes may share a secret hash once the ids are
        // split off, so CodeHash isn't unique (or indexed) any more. Dropped first, so the update below can't trip it.
        migrationBuilder.DropIndex(
            name: "IX_PairingCodes_CodeHash",
            table: "PairingCodes");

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

        // Put the ids back where the older code looks for them ("id:hash"), so codes still resolve after a rollback.
        // Codes whose id was cleared can't be found either way; their row id keeps them apart for the unique index.
        migrationBuilder.Sql("""
            UPDATE "PairingCodes" SET "CodeHash" = "PublicId" || ':' || "CodeHash"
            WHERE "PublicId" IS NOT NULL;
            """);
        migrationBuilder.Sql("""
            UPDATE "PairingCodes" SET "CodeHash" = 'retired-' || "Id" || ':' || "CodeHash"
            WHERE "PublicId" IS NULL;
            """);

        migrationBuilder.DropColumn(
            name: "PublicId",
            table: "PairingCodes");

        migrationBuilder.CreateIndex(
            name: "IX_PairingCodes_CodeHash",
            table: "PairingCodes",
            column: "CodeHash",
            unique: true);
    }
}
