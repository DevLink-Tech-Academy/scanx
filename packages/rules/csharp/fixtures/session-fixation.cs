// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.user-enumeration (adjudicates only session-fixation)
namespace Fixtures
{
    public class AccountController : Controller
    {
        [HttpPost("login")] // expect-finding: cs.session-fixation covers: System.Web SessionState
        public ActionResult Login(string user)
        {
            FormsAuthentication.SetAuthCookie(user, false);
            Session["user"] = user;
            return View();
        }

        // Hardened: the old session is abandoned before the signed-in state is stored.
        [HttpPost("signin")]
        public ActionResult SignIn(string user)
        {
            Session.Abandon();
            Session["user"] = user;
            return View();
        }
    }
}
