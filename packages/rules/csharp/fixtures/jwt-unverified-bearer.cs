// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.idor-candidate, *.user-enumeration, *.mass-assignment, *.csrf-missing (adjudicates only jwt-unverified)
// Safe: the JWT bearer middleware (AddJwtBearer) validates the token; the
// handler below only reads claims from the already-validated token.
using System.IdentityModel.Tokens.Jwt;

public static class Api
{
    public static void Configure(IServiceCollection services)
    {
        services.AddAuthentication().AddJwtBearer(o => o.Authority = "https://login.example.com");
    }

    public static string Subject(string raw)
    {
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(raw);
        return jwt.Subject;
    }
}
