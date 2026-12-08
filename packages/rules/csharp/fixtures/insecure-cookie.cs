using System;
using Microsoft.AspNetCore.Http;

namespace Fixtures
{
    public class InsecureCookie
    {
        public CookieOptions Options()
        {
            return new CookieOptions { HttpOnly = true, Secure = false }; // expect-finding: cs.insecure-cookie covers: ASP.NET Core CookieOptions
        }

        public void Legacy(System.Web.HttpCookie c)
        {
            c.HttpOnly = false; // expect-finding: cs.insecure-cookie covers: System.Web HttpCookie
        }

        // Hardened.
        public CookieOptions Safe()
        {
            return new CookieOptions { HttpOnly = true, Secure = true };
        }
    }
}

// Plan 12 Task 6: cookies created without HttpOnly (the ASP.NET Core default is false).
public class CookieDefaults
{
    public void Write(Microsoft.AspNetCore.Http.HttpResponse response, bool secure)
    {
        response.Cookies.Append("prefs", "dark"); // expect-finding: cs.insecure-cookie covers: ASP.NET Core CookieOptions
        response.Cookies.Append("sid", "v", new CookieOptions { Secure = true }); // expect-finding: cs.insecure-cookie covers: ASP.NET Core CookieOptions
        // Hardened: both flags set (a variable counts as a deliberate choice).
        response.Cookies.Append("sid2", "v", new CookieOptions { HttpOnly = true, Secure = secure });
        var o = new CookieOptions();
        o.HttpOnly = true;
        o.Secure = secure;
        response.Cookies.Append("sid3", "v", o);
    }
}

// Plan 12 parity: the antiforgery (double-submit XSRF) cookie must be readable by the SPA script.
public class AntiforgeryCookie
{
    public void Configure(IServiceCollection services)
    {
        services.AddAntiforgery(o =>
        {
            o.HeaderName = "X-XSRF-TOKEN";
            o.Cookie.HttpOnly = false;
        });
    }
}

// Final review I5: deleting a cookie creates no credential.
public class CookieDeletion
{
    public void Logout(Microsoft.AspNetCore.Http.HttpResponse response)
    {
        response.Cookies.Delete("sid", new CookieOptions { Path = "/", Secure = true });
    }
}
