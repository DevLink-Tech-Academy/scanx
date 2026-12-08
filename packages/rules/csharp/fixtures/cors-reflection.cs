using System.DirectoryServices;

namespace Fixtures
{
    public class CorsReflection
    {
        public void Reflect()
        {
            string origin;
            origin = Request.Headers["Origin"];
            Response.AddHeader("Access-Control-Allow-Origin", origin); // expect-finding: cs.cors-reflection covers: System.Web HttpResponse
        }

        public void ReflectCore()
        {
            string origin;
            origin = Request.Headers["Origin"];
            Response.Headers["Access-Control-Allow-Origin"] = origin; // expect-finding: cs.cors-reflection covers: ASP.NET Core HttpResponse
        }

        // Hardened: fixed origin.
        public void Fixed()
        {
            Response.AddHeader("Access-Control-Allow-Origin", "https://app.example.com");
        }
    }
}
