// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.idor-candidate
namespace Fixtures
{
    public class PagesController : Controller
    {
        public ActionResult Show(string page, object model)
        {
            string name = Request.QueryString["view"];
            return View(name, model); // expect-finding: cs.file-inclusion covers: ASP.NET MVC View
        }

        public object ShowPartial(IHtmlHelper html)
        {
            string name = Request.QueryString["partial"];
            return html.Partial(name); // expect-finding: cs.file-inclusion covers: Razor partials
        }

        // Hardened: a model object is not a view name.
        public ActionResult ShowModel()
        {
            var model = Request.QueryString["q"];
            return View(model);
        }
    }
}
