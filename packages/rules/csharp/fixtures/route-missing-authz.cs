// scanx-fixture-ignore: *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
namespace Fixtures
{
    public class TransferController : Controller
    {
        [HttpPost("transfer")] // expect-finding: cs.route-missing-authz covers: ASP.NET Core MVC
        public IActionResult Transfer() { return Ok(); }

        [Authorize]
        [HttpPost("account/delete")]
        public IActionResult Delete() { return Ok(); }

        [HttpPost("login")]
        public IActionResult Login() { return Ok(); }
    }

    // Convention-routed: the exemptions match a path SEGMENT, not a controller name that contains the word.
    public class VaultRegisterController : Controller
    {
        [HttpPost] // expect-finding: cs.route-missing-authz covers: ASP.NET Core MVC
        public ActionResult Edit(int id) { return View(); }
    }

    public class AccountController : Controller
    {
        [HttpPost]
        public ActionResult ForgotPassword(string email) { return View(); }

        [HttpPost]
        public ActionResult ResetPassword(string token) { return View(); }
    }
}
