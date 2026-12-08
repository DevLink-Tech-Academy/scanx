using System.DirectoryServices;

namespace Fixtures
{
    public class HeaderInjection
    {
        public void SetIt()
        {
            string t;
            t = Request.QueryString["t"];
            Response.AddHeader("X-Trace", t); // expect-finding: cs.header-injection covers: System.Web HttpResponse
        }

        public void SetCore()
        {
            string t;
            t = Request.Query["t"];
            Response.Headers["X-Trace"] = t; // expect-finding: cs.header-injection covers: ASP.NET Core HttpResponse
        }

        // Hardened: constant header.
        public void Fixed()
        {
            Response.AddHeader("X-Frame-Options", "DENY");
        }
    }
}
