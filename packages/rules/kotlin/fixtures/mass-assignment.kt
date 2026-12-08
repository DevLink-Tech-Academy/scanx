// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only mass-assignment)
@RestController
class Users(private val repo: UserRepository) {
    @PostMapping("/users")
    fun create(@RequestBody user: User): User {
        return repo.save(user) // expect-finding: kt.mass-assignment covers: Spring Data repositories
    }

    @PutMapping("/users/{id}")
    fun update(@PathVariable id: Long, @Valid @RequestBody user: User) = repo.save(user) // expect-finding: kt.mass-assignment covers: Spring Data repositories

    // Hardened: a DTO carries only the client-settable fields.
    @PostMapping("/profiles")
    fun profile(@RequestBody dto: ProfileDto): User {
        val u = User(dto.name)
        return repo.save(u)
    }
}

// Depth: JPA EntityManager.
@RestController
class Accounts(private val em: EntityManager) {
    @PostMapping("/accounts")
    fun create(@RequestBody account: Account) {
        em.persist(account) // expect-finding: kt.mass-assignment covers: JPA EntityManager
    }

    // Hardened: a DTO.
    @PostMapping("/account-profiles")
    fun profile(@RequestBody dto: AccountDto) {
        em.persist(Account(dto.name))
    }
}
