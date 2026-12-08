// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only mass-assignment)
@RestController
class Users {
  @PostMapping("/users")
  public User create(@RequestBody User user, UserRepository repo) {
    return repo.save(user); // expect-finding: java.mass-assignment  covers: Spring Data repositories
  }

  @PutMapping("/users/{id}")
  public User update(@PathVariable Long id, @Valid @RequestBody User user, UserRepository repo) {
    return repo.save(user); // expect-finding: java.mass-assignment
  }

  // Hardened: a DTO carries only the client-settable fields.
  @PostMapping("/profiles")
  public User profile(@RequestBody ProfileDto dto, UserRepository repo) {
    User u = new User();
    u.setName(dto.getName());
    return repo.save(u);
  }

  @PostMapping("/profiles2")
  public User profile2(@RequestBody ProfileRequest body, UserRepository repo) {
    return repo.save(body);
  }

  // Depth: JPA EntityManager.
  @PostMapping("/users/jpa")
  public User createJpa(@RequestBody User user, javax.persistence.EntityManager em) {
    em.persist(user); // expect-finding: java.mass-assignment  covers: JPA EntityManager
    return user;
  }
}
