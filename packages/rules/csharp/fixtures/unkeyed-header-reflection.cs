namespace Fixtures
{
    public class HeaderReflection : Controller
    {
        public IActionResult Link()
        {
            string host = Request.Headers["X-Forwarded-Host"];
            return Redirect("https://" + host + "/home"); // expect-finding: cs.unkeyed-header-reflection expect-finding: cs.open-redirect covers: ASP.NET Core MVC
        }

        // Hardened: a configured origin.
        public IActionResult LinkSafe(string configured)
        {
            return Redirect("https://" + configured + "/home");
        }
    }
}
