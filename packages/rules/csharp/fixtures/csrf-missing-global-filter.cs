// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration, *.mass-assignment (adjudicates only csrf-missing)
// Cookie authentication, but anti-forgery validation is installed globally.
using Microsoft.AspNetCore.Mvc;

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie();
        services.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));
    }
}

public class TransferController : Controller
{
    [HttpPost("transfer")]
    public IActionResult Transfer(string to) { return Ok(); }
}
