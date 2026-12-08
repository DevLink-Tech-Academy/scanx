// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration, *.mass-assignment (adjudicates only csrf-missing)
// Bearer-token API: no cookie authentication anywhere in the project, so CSRF does not apply.
using Microsoft.AspNetCore.Mvc;

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddAuthentication().AddJwtBearer();
    }
}

public class OrdersController : ControllerBase
{
    [HttpPost("orders")]
    public IActionResult Create(string item) { return Ok(); }
}
