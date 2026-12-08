// scanx-fixture-ignore: *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@RestController
@RequestMapping("/api")
class MissingAuthz {
  @PostMapping("/transfer") // expect-finding: java.route-missing-authz  covers: Spring MVC
  public String transfer() { return ""; }
  @PostMapping("/account/delete")
  @PreAuthorize("hasRole('USER')")
  public String delete() { return ""; }
  @PostMapping("/login")
  public String login() { return ""; }
}

// Depth: JAX-RS resource methods.
@Path("/orders")
class OrderResource {
  @POST // expect-finding: java.route-missing-authz  covers: JAX-RS
  @Path("/transfer")
  public Response transfer(String body) { return null; }
  @DELETE
  @Path("/{id}")
  @RolesAllowed("admin")
  public Response delete(@PathParam("id") long id) { return null; }
  @PUT
  @Path("/{id}")
  @PermitAll
  public Response touch(@PathParam("id") long id) { return null; }
  // Ordinary code of the same shape: a sub-resource locator (no verb) is not a route.
  @Path("/items")
  public ItemResource items() { return new ItemResource(); }
}
@Path("/admin")
@RolesAllowed("admin")
class AdminResource {
  @POST
  @Path("/purge")
  public Response purge() { return null; }
}
// HTTP clients reuse the JAX-RS / Retrofit verb names: not routes.
interface TransferClient {
  @POST
  @Path("/transfer")
  Response transfer(String body);
}
interface TransferApi {
  @POST("orders/transfer")
  Call<Void> transfer(@Body String body);
}
