using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Rigging.Web.Data.Migrations;

/// <inheritdoc />
public partial class _20261223050923_NormalizeEntraSubjects : Migration
{
    // Now, in the UTC ticks Rigging stores times in.
    private const string Now = "(CAST(strftime('%s', 'now') AS INTEGER) * 10000000 + 621355968000000000)";

    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // Sign-in writes Entra identities one way: the tenant in the issuer and the object id in lower case. Links (and
        // their revocations) made with `admin link` before it kept the case they were typed in (a tenant id in the
        // settings, an object id on the command line), and would never match. Only object-id rows (GUID-shaped subjects
        // under an Entra issuer) change: a provider that matches Entra's case-sensitive `sub` instead keeps its rows.

        // A revocation older than a link to the same identity in another case: that relink would have cleared it.
        migrationBuilder.Sql(
            $"DELETE FROM \"RevokedIdentities\" WHERE {ObjectId("\"RevokedIdentities\"")} AND EXISTS (SELECT 1 FROM \"AdminLinks\" AS o " +
            $"WHERE {Same("o", "\"RevokedIdentities\"")} AND o.\"CreatedAt\" >= \"RevokedIdentities\".\"RevokedAt\");");

        // One row per identity: a link already in sign-in's form, else the oldest; a revocation's deprovisioning over a
        // logout, then the latest, so no revocation is weakened.
        var losingLinks = Outranked("AdminLinks",
            "CASE WHEN {0}.\"Subject\" = lower({0}.\"Subject\") AND {0}.\"Issuer\" = lower({0}.\"Issuer\") THEN 0 ELSE 1 END", "{0}.\"Id\"");
        // An admin whose only link goes this way never signed in with it, but must not be left as a local admin with
        // whatever session or token it had: disabled, signed out, its tokens revoked.
        migrationBuilder.Sql($"CREATE TEMP TABLE \"rigging_unlinked\" AS SELECT DISTINCT \"AdminId\" FROM \"AdminLinks\" WHERE {losingLinks};");
        migrationBuilder.Sql($"DELETE FROM \"AdminLinks\" WHERE {losingLinks};");
        migrationBuilder.Sql(
            "DELETE FROM \"rigging_unlinked\" WHERE EXISTS (SELECT 1 FROM \"AdminLinks\" AS l WHERE l.\"AdminId\" = \"rigging_unlinked\".\"AdminId\");");
        migrationBuilder.Sql(
            "UPDATE \"Admins\" SET \"Disabled\" = 1, \"AuthorizedUntil\" = NULL WHERE \"Id\" IN (SELECT \"AdminId\" FROM \"rigging_unlinked\");");
        migrationBuilder.Sql(
            $"UPDATE \"AdminSessions\" SET \"RevokedAt\" = {Now} WHERE \"RevokedAt\" IS NULL AND \"AdminId\" IN (SELECT \"AdminId\" FROM \"rigging_unlinked\");");
        migrationBuilder.Sql(
            $"UPDATE \"ApiTokens\" SET \"RevokedAt\" = {Now} WHERE \"RevokedAt\" IS NULL AND \"CreatedByAdminId\" IN (SELECT \"AdminId\" FROM \"rigging_unlinked\");");
        migrationBuilder.Sql("DROP TABLE \"rigging_unlinked\";");

        migrationBuilder.Sql($"DELETE FROM \"RevokedIdentities\" WHERE " + Outranked("RevokedIdentities",
            "CASE WHEN {0}.\"Kind\" = 'deprovisioned' THEN 0 ELSE 1 END", "-{0}.\"RevokedAt\"", "{0}.\"Id\"") + ";");

        foreach (var table in new[] { "AdminLinks", "RevokedIdentities" })
        {
            migrationBuilder.Sql(
                $"UPDATE \"{table}\" SET \"Subject\" = lower(\"Subject\"), \"Issuer\" = lower(\"Issuer\") WHERE {ObjectId($"\"{table}\"")} " +
                "AND (\"Subject\" <> lower(\"Subject\") OR \"Issuer\" <> lower(\"Issuer\"));");
        }
    }

    private static string ObjectId(string row) =>
        $"{row}.\"Issuer\" LIKE 'https://login.microsoftonline.com/%' AND length({row}.\"Subject\") = 36 " +
        $"AND {row}.\"Subject\" NOT GLOB '*[^0-9A-Fa-f-]*'";

    private static string Same(string other, string row) =>
        $"{other}.\"Provider\" = {row}.\"Provider\" AND lower({other}.\"Issuer\") = lower({row}.\"Issuer\") " +
        $"AND lower({other}.\"Subject\") = lower({row}.\"Subject\")";

    /// <summary>The object-id rows of <paramref name="table"/> another row of the same identity outranks (lower ranks win, in order).</summary>
    private static string Outranked(string table, params string[] ranks)
    {
        var row = $"\"{table}\"";
        string Rank(int i, string of) => string.Format(System.Globalization.CultureInfo.InvariantCulture, ranks[i], of);
        var better = new List<string>();
        for (var i = 0; i < ranks.Length; i++)
        {
            var equalBefore = Enumerable.Range(0, i).Select(j => $"({Rank(j, "o")}) = ({Rank(j, row)})");
            better.Add("(" + string.Join(" AND ", equalBefore.Append($"({Rank(i, "o")}) < ({Rank(i, row)})")) + ")");
        }

        return $"{ObjectId(row)} AND EXISTS (SELECT 1 FROM {row} AS o WHERE {ObjectId("o")} AND {Same("o", row)} " +
            $"AND o.\"Id\" <> {row}.\"Id\" AND ({string.Join(" OR ", better)}))";
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {

    }
}
