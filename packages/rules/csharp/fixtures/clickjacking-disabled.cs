public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddAntiforgery(o => o.SuppressXFrameOptionsHeader = true); // expect-finding: cs.clickjacking-disabled covers: ASP.NET Core antiforgery options
    }

    public void Strip(HttpContext ctx)
    {
        ctx.Response.Headers.Remove("X-Frame-Options"); // expect-finding: cs.clickjacking-disabled covers: response headers
    }

    // Hardened.
    public void Keep(HttpContext ctx)
    {
        ctx.Response.Headers.Remove("Server");
    }
}
