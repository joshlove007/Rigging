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
        // checked kept the case they were typed in, and never matched. One identity may be stored in several cases
        // (retyped after a sign-in didn't match), so first keep one row per identity, then lower-case it:
        // - a link: the lower-case one (the only form sign-in ever matched), else the oldest;
        // - a revocation: a deprovisioning over a logout, then the latest, so no revocation is weakened.
        const string Entra = "'https://login.microsoftonline.com/%'";
        migrationBuilder.Sql(
            "DELETE FROM \"AdminLinks\" WHERE \"Issuer\" LIKE " + Entra + " AND EXISTS (SELECT 1 FROM \"AdminLinks\" AS o " +
            "WHERE o.\"Provider\" = \"AdminLinks\".\"Provider\" AND o.\"Issuer\" = \"AdminLinks\".\"Issuer\" " +
            "AND lower(o.\"Subject\") = lower(\"AdminLinks\".\"Subject\") AND o.\"Id\" <> \"AdminLinks\".\"Id\" AND (" +
            "(CASE WHEN o.\"Subject\" = lower(o.\"Subject\") THEN 0 ELSE 1 END) < (CASE WHEN \"AdminLinks\".\"Subject\" = lower(\"AdminLinks\".\"Subject\") THEN 0 ELSE 1 END) " +
            "OR ((CASE WHEN o.\"Subject\" = lower(o.\"Subject\") THEN 0 ELSE 1 END) = (CASE WHEN \"AdminLinks\".\"Subject\" = lower(\"AdminLinks\".\"Subject\") THEN 0 ELSE 1 END) " +
            "AND o.\"Id\" < \"AdminLinks\".\"Id\")));");
        migrationBuilder.Sql(
            "DELETE FROM \"RevokedIdentities\" WHERE \"Issuer\" LIKE " + Entra + " AND EXISTS (SELECT 1 FROM \"RevokedIdentities\" AS o " +
            "WHERE o.\"Provider\" = \"RevokedIdentities\".\"Provider\" AND o.\"Issuer\" = \"RevokedIdentities\".\"Issuer\" " +
            "AND lower(o.\"Subject\") = lower(\"RevokedIdentities\".\"Subject\") AND o.\"Id\" <> \"RevokedIdentities\".\"Id\" AND (" +
            "(CASE WHEN o.\"Kind\" = 'deprovisioned' THEN 0 ELSE 1 END) < (CASE WHEN \"RevokedIdentities\".\"Kind\" = 'deprovisioned' THEN 0 ELSE 1 END) " +
            "OR ((CASE WHEN o.\"Kind\" = 'deprovisioned' THEN 0 ELSE 1 END) = (CASE WHEN \"RevokedIdentities\".\"Kind\" = 'deprovisioned' THEN 0 ELSE 1 END) " +
            "AND (o.\"RevokedAt\" > \"RevokedIdentities\".\"RevokedAt\" OR (o.\"RevokedAt\" = \"RevokedIdentities\".\"RevokedAt\" AND o.\"Id\" < \"RevokedIdentities\".\"Id\")))));");
        foreach (var table in new[] { "AdminLinks", "RevokedIdentities" })
        {
            migrationBuilder.Sql(
                $"UPDATE \"{table}\" SET \"Subject\" = lower(\"Subject\") " +
                "WHERE \"Issuer\" LIKE " + Entra + " AND \"Subject\" <> lower(\"Subject\");");
        }
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {

    }
}
