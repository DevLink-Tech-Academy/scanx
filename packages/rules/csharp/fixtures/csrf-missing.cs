// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration, *.mass-assignment (adjudicates only csrf-missing)
using Microsoft.AspNetCore.Mvc;

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        // Cookie authentication: the browser attaches the credential to cross-site requests.
        services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie();
    }
}

public class TransferController : Controller
{
    [HttpPost("transfer")] // expect-finding: cs.csrf-missing covers: ASP.NET Core MVC
    public IActionResult Transfer(string to) { return Ok(); }

    // Hardened: the anti-forgery token is validated.
    [ValidateAntiForgeryToken]
    [HttpPost("settings")]
    public IActionResult Settings(string theme) { return Ok(); }

    // Not CSRF-exposed: an anonymous (pre-authentication) endpoint has no session to ride.
    [AllowAnonymous]
    [HttpPost("Authenticate")]
    public IActionResult Authenticate(string user, string password) { return Ok(); }
}
