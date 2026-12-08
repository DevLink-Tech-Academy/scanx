// scanx-fixture-ignore: *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration, *.mass-assignment (adjudicates only the route authz rules)
// ASP.NET MVC 5: [Authorize] is installed globally in FilterConfig, so no route needs its own guard.
using System.Web.Mvc;

public class FilterConfig
{
    public static void RegisterGlobalFilters(GlobalFilterCollection filters)
    {
        filters.Add(new HandleErrorAttribute());
        filters.Add(new AuthorizeAttribute());
    }
}

public class AdminController : Controller
{
    [HttpGet]
    [Route("admin/users")]
    public ActionResult Users() { return View(); }

    [HttpPost]
    [Route("transfer")]
    public ActionResult Transfer(string to) { return View(); }
}
