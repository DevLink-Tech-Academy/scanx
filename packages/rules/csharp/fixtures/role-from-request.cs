using System;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Fixtures
{
    public class RoleFromRequest
    {
        public void Promote(Microsoft.AspNetCore.Http.HttpRequest Request, Account a)
        {
            a.Role = Request.Query["role"]; // expect-finding: cs.role-from-request covers: ASP.NET request data
        }

        // Hardened.
        public void PromoteSafe(Microsoft.AspNetCore.Http.HttpRequest Request, Account a)
        {
            a.Role = "member";
            a.Nickname = Request.Query["nick"];
        }
    }
    // Phase 5: ASP.NET Core Identity role / role claim chosen by the request.
    public class RoleIdentity
    {
        public async Task Grant(Microsoft.AspNetCore.Http.HttpRequest Request, UserManager<AppUser> userManager, AppUser user)
        {
            await userManager.AddToRoleAsync(user, Request.Form["role"]); // expect-finding: cs.role-from-request covers: ASP.NET Core Identity
        }

        public Claim RoleClaim(Microsoft.AspNetCore.Http.HttpRequest Request)
        {
            return new Claim(ClaimTypes.Role, Request.Query["role"]); // expect-finding: cs.role-from-request covers: ASP.NET Core Identity
        }

        // Hardened: a server-chosen role; a non-role claim carrying request data.
        public async Task<Claim> GrantSafe(Microsoft.AspNetCore.Http.HttpRequest Request, UserManager<AppUser> userManager, AppUser user)
        {
            await userManager.AddToRoleAsync(user, "Member");
            return new Claim(ClaimTypes.GivenName, Request.Query["name"]);
        }
    }
    public class Account { public string Role; public string Nickname; }
}
