using System;
using Microsoft.AspNetCore.Http;

namespace Fixtures
{
    public class CorsPermissive
    {
        public void Policy(Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder p)
        {
            p.SetIsOriginAllowed(origin => true).AllowCredentials(); // expect-finding: cs.cors-permissive covers: ASP.NET Core CORS policy
            p.WithOrigins("*"); // expect-finding: cs.cors-permissive covers: ASP.NET Core CORS policy
        }

        public void Header(HttpResponse r)
        {
            r.Headers.Add("Access-Control-Allow-Origin", "*"); // expect-finding: cs.cors-permissive covers: response headers
        }

        // Hardened.
        public void Safe(Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder p)
        {
            p.WithOrigins("https://app.example.com").AllowCredentials();
        }

        // Phase 2: ASP.NET Web API EnableCors (System.Web.Http.Cors).
        public void WebApiConfig(System.Web.Http.HttpConfiguration config)
        {
            var cors = new EnableCorsAttribute("*", "*", "*") { SupportsCredentials = true }; // expect-finding: cs.cors-permissive covers: ASP.NET Web API EnableCors
            config.EnableCors(new EnableCorsAttribute(origins: "*", headers: "*", methods: "*")); // expect-finding: cs.cors-permissive covers: ASP.NET Web API EnableCors
        }

        // Hardened: an allow-listed origin; ASP.NET Core [EnableCors] names a policy.
        public void WebApiConfigSafe(System.Web.Http.HttpConfiguration config)
        {
            config.EnableCors(new EnableCorsAttribute("https://app.example.com", "*", "*") { SupportsCredentials = true });
        }
    }

    [EnableCors(origins: "*", headers: "*", methods: "*", SupportsCredentials = true)] // expect-finding: cs.cors-permissive covers: ASP.NET Web API EnableCors
    public class OpenApiController : ApiController
    {
        [EnableCors("*", "*", "GET")] // expect-finding: cs.cors-permissive covers: ASP.NET Web API EnableCors
        public string Get() { return "x"; }

        [EnableCors(origins: "*", headers: "*", methods: "POST")] // expect-finding: cs.cors-permissive covers: ASP.NET Web API EnableCors
        public string Post() { return "x"; }
    }

    [EnableCors(origins: "https://app.example.com", headers: "*", methods: "*")]
    public class PartnerApiController : ApiController
    {
        [EnableCors("MyPolicy")]
        public string Get() { return "x"; }
    }
}
