// scanx-fixture-ignore: *.route-missing-authz, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
namespace Fixtures
{
    public class AdminController : Controller
    {
        [HttpGet("admin/users")] // expect-finding: cs.route-unauthenticated covers: ASP.NET Core MVC
        public IActionResult Users() { return Ok(); }

        [Authorize]
        [HttpGet("profile")]
        public IActionResult Profile() { return Ok(); }
    }
}
