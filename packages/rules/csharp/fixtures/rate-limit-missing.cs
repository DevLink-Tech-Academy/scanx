// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
namespace Fixtures
{
    public class LoginController : Controller
    {
        [HttpPost("login")] // expect-finding: cs.rate-limit-missing covers: ASP.NET Core MVC
        public IActionResult Login() { return Ok(); }

        [EnableRateLimiting("login")]
        [HttpPost("reset")]
        public IActionResult Reset() { return Ok(); }
    }
}
