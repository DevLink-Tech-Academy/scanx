// Final review I5: the cookie-policy middleware forces HttpOnly on every appended cookie.
public class Startup
{
    public void Configure(IApplicationBuilder app)
    {
        app.UseCookiePolicy(new CookiePolicyOptions { HttpOnly = HttpOnlyPolicy.Always, Secure = CookieSecurePolicy.Always });
    }
}

public class Prefs
{
    public void Write(Microsoft.AspNetCore.Http.HttpResponse response)
    {
        response.Cookies.Append("lang", "en");
    }
}
