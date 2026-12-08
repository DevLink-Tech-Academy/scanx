// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration, *.mass-assignment (adjudicates only csrf-missing)
// ASP.NET Core Identity registers cookie authentication internally.
using Microsoft.AspNetCore.Mvc;

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddDefaultIdentity<IdentityUser>().AddEntityFrameworkStores<AppDbContext>();
    }
}

public class AccountController : Controller
{
    [Authorize] // expect-finding: cs.csrf-missing covers: ASP.NET Core Identity
    [HttpPost("email")]
    public IActionResult ChangeEmail(string email) { return Ok(); }
}
