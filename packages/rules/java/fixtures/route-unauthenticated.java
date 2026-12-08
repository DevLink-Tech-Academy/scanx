// scanx-fixture-ignore: *.route-missing-authz, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@RestController
@RequestMapping("/api")
class Unauthenticated {
  @GetMapping("/admin/users") // expect-finding: java.route-unauthenticated  covers: Spring MVC
  public String users() { return ""; }
  @GetMapping("/profile")
  @Secured("ROLE_USER")
  public String profile() { return ""; }
  @GetMapping("/items")
  public String items() { return ""; }
}

// Depth: JAX-RS resource methods.
@Path("/api")
class AdminStatsResource {
  @GET // expect-finding: java.route-unauthenticated  covers: JAX-RS
  @Path("/admin/users")
  public String users() { return ""; }
  @GET
  @Path("/account")
  @RolesAllowed("user")
  public String account() { return ""; }
  @GET
  @Path("/items")
  public String items() { return ""; }
}
interface AdminClient {
  @GET
  @Path("/admin/users")
  String users();
}
interface AdminApi {
  @GET("admin/users")
  Call<String> users();
}
