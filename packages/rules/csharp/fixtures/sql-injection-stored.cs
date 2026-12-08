// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only second-order SQL)
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

public class ReportTables
{
    public async Task Build(IReportRepository repo, int reportId)
    {
        var report = await repo.GetByIdAsync(reportId);
        var cmd = new SqlCommand("CREATE TABLE " + report.TableName + " (id int)"); // expect-finding: cs.sql-injection-stored covers: EF Core / repository lookups
    }

    public void FromReader(SqlDataReader reader, SqlConnection conn)
    {
        var name = reader.GetString(0);
        var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM audit WHERE name = '" + name + "'"; // expect-finding: cs.sql-injection-stored covers: ADO.NET DataReader
        var safe = new SqlCommand("DELETE FROM audit WHERE name = @n");
        safe.Parameters.AddWithValue("@n", name);
    }

    // Dapper: a row read back with QueryFirst<T> / QuerySingle<T>, then concatenated into Dapper SQL.
    public void FromDapper(IDbConnection conn, int id)
    {
        var report = conn.QueryFirst<Report>("SELECT * FROM reports WHERE id = @id", new { id });
        conn.Execute("DROP TABLE " + report.TableName); // expect-finding: cs.sql-injection-stored covers: Dapper
        var owner = conn.QuerySingleOrDefault<string>("SELECT owner FROM reports WHERE id = @id", new { id });
        conn.Query<Audit>("SELECT * FROM audit WHERE owner = '" + owner + "'"); // expect-finding: cs.sql-injection-stored covers: Dapper
        conn.Query<Audit>("SELECT * FROM audit WHERE owner = @owner", new { owner });
    }

    // Hardened: the stored identifier is validated before it reaches DDL.
    public async Task BuildGuarded(IReportRepository repo, int reportId)
    {
        var report = await repo.GetByIdAsync(reportId);
        if (!Regex.IsMatch(report.TableName, "^[A-Za-z_][A-Za-z0-9_]*$")) throw new System.ArgumentException("bad name");
        var cmd = new SqlCommand("CREATE TABLE " + report.TableName + " (id int)");
    }
}
