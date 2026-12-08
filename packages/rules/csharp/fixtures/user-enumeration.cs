// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate (adjudicates only its own route rule)
namespace Fixtures
{
    public class LoginController : Controller
    {
        [HttpPost("login")] // expect-finding: cs.user-enumeration covers: ASP.NET Core MVC
        public IActionResult Login(string email) { return email == null ? NotFound("User not found") : Unauthorized("Wrong password"); }

        [HttpPost("signin")]
        public IActionResult Signin(string email) { return Unauthorized("Invalid email or password"); }
    }
}
