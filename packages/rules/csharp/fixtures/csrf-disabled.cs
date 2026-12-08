using System;
using Microsoft.AspNetCore.Http;

namespace Fixtures
{
    public class CsrfDisabled
    {
        public void Configure(Microsoft.AspNetCore.Mvc.MvcOptions options)
        {
            options.Filters.Add(new IgnoreAntiforgeryTokenAttribute()); // expect-finding: cs.csrf-disabled covers: ASP.NET Core MVC
        }

        // Hardened.
        public void ConfigureSafe(Microsoft.AspNetCore.Mvc.MvcOptions options)
        {
            options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute());
        }

        // Phase 2: minimal API endpoint opting out of antiforgery validation.
        public void MapMinimal(WebApplication app)
        {
            app.MapPost("/upload", (IFormFile file) => Results.Ok()).RequireAuthorization().DisableAntiforgery(); // expect-finding: cs.csrf-disabled covers: ASP.NET Core minimal APIs
        }

        // Hardened: validation left on (the default for form-bound minimal API endpoints).
        public void MapMinimalSafe(WebApplication app)
        {
            app.UseAntiforgery();
            app.MapPost("/upload", (IFormFile file) => Results.Ok()).RequireAuthorization();
        }
    }
}

// Plan 9 Task 4: [IgnoreAntiforgeryToken] attributes.
[IgnoreAntiforgeryToken] // expect-finding: cs.csrf-disabled covers: ASP.NET Core MVC
public class NoCsrfPages : PageModel
{
    [IgnoreAntiforgeryToken(Order = 1001)] // expect-finding: cs.csrf-disabled covers: ASP.NET Core MVC
    public void OnPost() { }
}
// Hardened: tokens validated.
[AutoValidateAntiforgeryToken]
public class CsrfPages : PageModel
{
    [ValidateAntiForgeryToken]
    public void OnPost() { }
}
