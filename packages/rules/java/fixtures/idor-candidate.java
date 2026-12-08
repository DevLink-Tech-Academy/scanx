// scanx-fixture-ignore: *.entity-exposure, *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.user-enumeration (adjudicates only its own route rule)
@RestController
class Orders {
  @GetMapping("/orders/{id}") // expect-finding: java.idor-candidate  covers: Spring Data repositories
  public Object get(@PathVariable Long id, OrderRepository repo) { return repo.findById(id); }

  @GetMapping("/mine/{id}")
  public Object mine(@PathVariable Long id, OrderRepository repo, java.security.Principal principal) {
    Object o = repo.findById(id);
    return SecurityContextHolder.getContext() != null ? o : null;
  }

  // Not IDOR: a constant id, an ownership check through the Principal, the principal's own record.
  @GetMapping("/config")
  public Object config(ConfigRepository configRepo) { return configRepo.findById(1L); }

  @GetMapping("/checked/{id}")
  public Object checked(@PathVariable Long id, OrderRepository repo, java.security.Principal principal) {
    Order o = repo.findById(id);
    return o.owner().equals(principal.getName()) ? o : null;
  }

  @GetMapping("/me")
  public Object me(@AuthenticationPrincipal User user, UserRepository users) { return users.findById(user.getId()); }

  // Plan 12 Task 8: write-by-id.
  @DeleteMapping("/orders/{id}") // expect-finding: java.idor-candidate
  public void delete(@PathVariable Long id, OrderRepository repo) { repo.deleteById(id); }

  @DeleteMapping("/mine/{id}")
  public void deleteMine(@PathVariable Long id, OrderRepository repo, java.security.Principal principal) {
    Order o = repo.findById(id);
    if (!o.owner().equals(principal.getName())) throw new SecurityException();
    repo.deleteById(id);
  }
}

// Depth: JPA EntityManager in a JAX-RS resource.
@Path("/invoices")
class InvoiceResource {
  EntityManager em;
  @GET // expect-finding: java.idor-candidate  covers: JPA EntityManager
  @Path("/{id}")
  public Invoice get(@PathParam("id") Long id) { return em.find(Invoice.class, id); }
  @GET
  @Path("/mine/{id}")
  public Invoice mine(@PathParam("id") Long id, @Context SecurityContext sc) {
    Invoice i = em.find(Invoice.class, id);
    return i.getOwner().equals(sc.getUserPrincipal().getName()) ? i : null;
  }
  // Not a client id: a constant key, and a cache (not an EntityManager) keyed by the id.
  @GET
  @Path("/default")
  public Invoice byDefault() { return em.find(Invoice.class, 1L); }
  @GET
  @Path("/cached/{id}")
  public Invoice cached(@PathParam("id") Long id) { return cache.find(Invoice.class, id); }
}
