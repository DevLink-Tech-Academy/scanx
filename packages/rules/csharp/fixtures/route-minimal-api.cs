// scanx-fixture-ignore: *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates the route heuristics on minimal-API routes)
public static class MinimalApi
{
    public static void Map(WebApplication app)
    {
        app.MapPost("/transfer", (Transfer t) => Results.Ok()); // expect-finding: cs.route-missing-authz covers: ASP.NET Core minimal APIs
        app.MapGet("/admin/users", () => Results.Ok()); // expect-finding: cs.route-unauthenticated covers: ASP.NET Core minimal APIs
        app.MapPost("/login", (Login l) => Results.Ok()); // expect-finding: cs.rate-limit-missing covers: ASP.NET Core minimal APIs

        // Hardened: guarded on the route itself.
        app.MapPost("/payments", (Transfer t) => Results.Ok()).RequireAuthorization();
        app.MapGet("/admin/settings", () => Results.Ok()).RequireAuthorization();
        // Guards given a policy name still count as guards (depth phase 5).
        app.MapPost("/signin", (Login l) => Results.Ok()).RequireRateLimiting("login");
        app.MapPost("/reset", (Login l) => Results.Ok()).WithName("Reset").RequireRateLimiting("login");
        var auth = app.MapGroup("/auth").RequireRateLimiting("login");
        auth.MapPost("/login", (Login l) => Results.Ok());
        app.MapGet("/admin/audit", () => Results.Ok()).RequireAuthorization("AdminPolicy");
    }
}
