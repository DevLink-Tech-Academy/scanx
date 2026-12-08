// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.idor-candidate, *.user-enumeration, *.mass-assignment, *.csrf-missing (adjudicates only jwt-unverified)
// Safe: an [Authorize] controller — the authentication middleware validated the
// bearer token before the action runs, so reading its claims is not unverified.
using System.IdentityModel.Tokens.Jwt;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[Authorize]
public class MeController : ControllerBase
{
    public IActionResult Me()
    {
        var raw = Request.Headers["Authorization"].ToString().Replace("Bearer ", "");
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(raw);
        return Ok(jwt.Claims.First(c => c.Type == "sub").Value);
    }
}

[Authorize(Roles = "admin")]
public class AdminController : ControllerBase
{
    public IActionResult Who(string raw)
    {
        var handler = new JwtSecurityTokenHandler();
        var jwt = handler.ReadJwtToken(raw);
        return Ok(jwt.Subject);
    }
}
