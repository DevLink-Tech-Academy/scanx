// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@RestController
@RequestMapping("/api")
class RateLimit {
  @PostMapping("/login") // expect-finding: java.rate-limit-missing  covers: Spring MVC
  public String login() { return ""; }
  @PostMapping("/reset")
  @RateLimiter(name = "login")
  public String reset() { return ""; }
}

// Depth: JAX-RS resource methods.
@Path("/auth")
class AuthResource {
  @POST // expect-finding: java.rate-limit-missing  covers: JAX-RS
  @Path("/login")
  public Response login(String body) { return null; }
  @POST
  @Path("/reset")
  @RateLimited
  public Response reset(String body) { return null; }
}
interface AuthApi {
  @POST("auth/login")
  Call<Void> login(@Body String body);
}
