using System.DirectoryServices;

namespace Fixtures
{
    public class OpenRedirect
    {
        public void Next()
        {
            string next;
            next = Request.QueryString["next"];
            Response.Redirect(next); // expect-finding: cs.open-redirect covers: System.Web HttpResponse
        }

        // Hardened: constant target.
        public void Home()
        {
            Response.Redirect("/home");
        }

        // Phase 2: ASP.NET Core minimal APIs.
        public IResult MinimalResults()
        {
            string next;
            next = Request.Query["next"];
            return Results.Redirect(next); // expect-finding: cs.open-redirect covers: ASP.NET Core minimal APIs
        }

        public IResult MinimalTyped()
        {
            string next;
            next = Request.Query["next"];
            return TypedResults.Redirect(next, true); // expect-finding: cs.open-redirect covers: ASP.NET Core minimal APIs
        }

        public void MinimalContext(HttpContext context)
        {
            string next;
            next = Request.Query["next"];
            context.Response.Redirect(next); // expect-finding: cs.open-redirect covers: ASP.NET Core minimal APIs
        }

        // Hardened: constant target, a local-only redirect, and an ordinary receiver named like a router.
        public IResult MinimalSafe(HttpContext context, UrlRewriter rewriter)
        {
            string next;
            next = Request.Query["next"];
            rewriter.Redirect(next, 301);
            context.Response.Redirect("/home");
            TypedResults.LocalRedirect(next);
            return Results.Redirect("/home");
        }
    }
}
