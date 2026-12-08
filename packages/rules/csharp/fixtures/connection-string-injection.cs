// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only connection-string injection)
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

[ApiController]
public class ConnectionsController : ControllerBase
{
    [HttpPost("test")]
    public IActionResult Test(string server)
    {
        var conn = new SqlConnection("Server=" + server + ";Database=app;Integrated Security=true"); // expect-finding: cs.connection-string-injection covers: SqlClient
        return Ok();
    }

    [HttpPost("test-pg")]
    public IActionResult TestPg(string host)
    {
        var pg = new NpgsqlConnection("Host=" + host + ";Database=app"); // expect-finding: cs.connection-string-injection covers: Npgsql
        var my = new MySqlConnection("Server=" + host + ";Database=app"); // expect-finding: cs.connection-string-injection covers: MySQL
        var ora = new OracleConnection("Data Source=" + host + ";User Id=app"); // expect-finding: cs.connection-string-injection covers: Oracle.ManagedDataAccess
        return Ok();
    }

    // EF Core provider configuration with a request-built connection string.
    [HttpPost("tenant")]
    public IActionResult Tenant(string tenant)
    {
        var options = new DbContextOptionsBuilder<AppDbContext>();
        options.UseSqlServer("Server=db;Database=" + tenant + ";Integrated Security=true"); // expect-finding: cs.connection-string-injection covers: EF Core configuration
        options.UseNpgsql($"Host={tenant};Database=app"); // expect-finding: cs.connection-string-injection covers: EF Core configuration
        options.UseMySql("Server=" + tenant + ";Database=app", ServerVersion.AutoDetect("Server=db")); // expect-finding: cs.connection-string-injection covers: EF Core configuration
        options.UseSqlite("Data Source=" + tenant + ".db"); // expect-finding: cs.connection-string-injection covers: EF Core configuration
        return Ok();
    }

    // Hardened: EF Core configured from configuration, whatever the request says.
    [HttpPost("tenant-safe")]
    public IActionResult TenantSafe(string tenant)
    {
        var options = new DbContextOptionsBuilder<AppDbContext>();
        options.UseSqlServer(System.Environment.GetEnvironmentVariable("DB_CONN"));
        options.UseSqlite("Data Source=app.db");
        return Ok();
    }

    // Hardened: the connection string comes from configuration.
    [HttpPost("safe")]
    public IActionResult Safe(string ignored)
    {
        var conn = new SqlConnection(System.Environment.GetEnvironmentVariable("DB_CONN"));
        // A data-bound control DataSource is not a connection string.
        grdEmail.DataSource = ignored;
        var builder = new SqlConnectionStringBuilder();
        builder.DataSource = ignored; // expect-finding: cs.connection-string-injection covers: SqlConnectionStringBuilder
        return Ok();
    }
}
