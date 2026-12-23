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
        // checked kept the case they were typed in, and never matched. Only object ids (GUID-shaped subjects under an
        // Entra issuer) change: a provider that matches Entra's case-sensitive `sub` instead keeps its rows as they are.
        migrationBuilder.Sql(
            // A revocation older than a link to the same identity in another case: that relink would have cleared it.
            $"DELETE FROM \"RevokedIdentities\" WHERE {ObjectId("\"RevokedIdentities\"")} AND EXISTS (SELECT 1 FROM \"AdminLinks\" AS l " +
            "WHERE l.\"Provider\" = \"RevokedIdentities\".\"Provider\" AND l.\"Issuer\" = \"RevokedIdentities\".\"Issuer\" " +
            "AND lower(l.\"Subject\") = lower(\"RevokedIdentities\".\"Subject\") AND l.\"CreatedAt\" >= \"RevokedIdentities\".\"RevokedAt\");");

        // One row per identity: a link's lower-case form (the only one sign-in ever matched), else the oldest; a
        // revocation's deprovisioning over a logout, then the latest, so no revocation is weakened.
        migrationBuilder.Sql(KeepOne("AdminLinks",
            "CASE WHEN {0}.\"Subject\" = lower({0}.\"Subject\") THEN 0 ELSE 1 END", "{0}.\"Id\""));
        migrationBuilder.Sql(KeepOne("RevokedIdentities",
            "CASE WHEN {0}.\"Kind\" = 'deprovisioned' THEN 0 ELSE 1 END", "-{0}.\"RevokedAt\"", "{0}.\"Id\""));

        foreach (var table in new[] { "AdminLinks", "RevokedIdentities" })
        {
            migrationBuilder.Sql(
                $"UPDATE \"{table}\" SET \"Subject\" = lower(\"Subject\") WHERE {ObjectId($"\"{table}\"")} AND \"Subject\" <> lower(\"Subject\");");
        }
    }

    private static string ObjectId(string row) =>
        $"{row}.\"Issuer\" LIKE 'https://login.microsoftonline.com/%' AND length({row}.\"Subject\") = 36 " +
        $"AND {row}.\"Subject\" NOT GLOB '*[^0-9A-Fa-f-]*'";

    /// <summary>Deletes every object-id row that another row of the same identity outranks (lower ranks win, in order).</summary>
    private static string KeepOne(string table, params string[] ranks)
    {
        var row = $"\"{table}\"";
        var better = new List<string>();
        for (var i = 0; i < ranks.Length; i++)
        {
            var equalBefore = ranks.Take(i).Select(r => $"({string.Format(System.Globalization.CultureInfo.InvariantCulture, r, "o")}) = ({string.Format(System.Globalization.CultureInfo.InvariantCulture, r, row)})");
            var less = $"({string.Format(System.Globalization.CultureInfo.InvariantCulture, ranks[i], "o")}) < ({string.Format(System.Globalization.CultureInfo.InvariantCulture, ranks[i], row)})";
            better.Add("(" + string.Join(" AND ", equalBefore.Append(less)) + ")");
        }

        return $"DELETE FROM {row} WHERE {ObjectId(row)} AND EXISTS (SELECT 1 FROM {row} AS o WHERE {ObjectId("o")} " +
            $"AND o.\"Provider\" = {row}.\"Provider\" AND o.\"Issuer\" = {row}.\"Issuer\" AND lower(o.\"Subject\") = lower({row}.\"Subject\") " +
            $"AND o.\"Id\" <> {row}.\"Id\" AND ({string.Join(" OR ", better)}));";
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {

    }
}
