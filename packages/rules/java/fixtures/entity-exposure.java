// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.session-fixation, *.user-enumeration (adjudicates only entity-exposure)
@RestController
class Users {
  @GetMapping("/users") // expect-finding: java.entity-exposure  covers: Spring Data repositories
  public List<User> list(UserRepository repo) { return repo.findAll(); }

  // Hardened: mapped to DTOs.
  @GetMapping("/users/summary")
  public List<UserDto> summary(UserRepository repo) { return repo.findAll().stream().map(UserDto::from).toList(); }
}

// Depth (phase 3): a JPA EntityManager lookup returned as the response body.
@RestController
class Accounts {
  @PersistenceContext
  private EntityManager entityManager;

  @GetMapping("/accounts/{id}") // expect-finding: java.entity-exposure  covers: JPA EntityManager
  public Account one(@PathVariable Long id) { return entityManager.find(Account.class, id); }

  @GetMapping("/accounts") // expect-finding: java.entity-exposure
  public List<Account> all() { return entityManager.createQuery("select a from Account a", Account.class).getResultList(); }

  // Hardened: mapped to a DTO; an ordinary finder with the same method name.
  @GetMapping("/accounts/{id}/summary")
  public AccountDto summary(@PathVariable Long id) { return AccountDto.from(entityManager.find(Account.class, id)); }

  @GetMapping("/search")
  public String search(@RequestParam String q, TextIndex index) { return index.find(q, 10); }
}
