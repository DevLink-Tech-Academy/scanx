// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only the binding sources)
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using System.Threading;

[ApiController]
[Route("api/reports")]
public class ReportsController : ControllerBase
{
    // ASP.NET Core binds action parameters from the request (Plan 12 route params).
    [HttpPost]
    public IActionResult Create([FromBody] ReportDto dto, CancellationToken ct)
    {
        var cmd = new SqlCommand("CREATE TABLE " + dto.TableName + " (id int)"); // expect-finding: cs.sql-injection
        return Ok();
    }

    [HttpGet("{name}")]
    public IActionResult ByName(string name)
    {
        var cmd = new SqlCommand("SELECT * FROM reports WHERE name = '" + name + "'"); // expect-finding: cs.sql-injection
        return Ok();
    }

    // Hardened: the bound value is a parameter, not SQL text.
    [HttpGet("safe/{name}")]
    public IActionResult Safe(string name)
    {
        var cmd = new SqlCommand("SELECT * FROM reports WHERE name = @name");
        cmd.Parameters.AddWithValue("@name", name);
        return Ok();
    }
}
