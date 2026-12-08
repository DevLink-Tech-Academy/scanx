// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.user-enumeration (adjudicates only its own route rule)
@RestController
class Orders {
    @GetMapping("/orders/{id}") // expect-finding: kt.idor-candidate covers: Spring Data repositories
    fun get(id: Long, repo: OrderRepository): Any? = repo.findById(id)

    @GetMapping("/mine/{id}")
    fun mine(id: Long, repo: OrderRepository): Any? {
        val o = repo.findById(id)
        return if (SecurityContextHolder.getContext() != null) o else null
    }

    // Not IDOR: a constant id, an ownership check through the Principal, the principal's own record.
    @GetMapping("/config")
    fun config(configRepo: ConfigRepository): Any? = configRepo.findById(1L)

    @GetMapping("/checked/{id}")
    fun checked(id: Long, repo: OrderRepository, principal: java.security.Principal): Any? {
        val o = repo.findById(id)
        return if (o.owner == principal.name) o else null
    }

    @GetMapping("/me")
    fun me(@AuthenticationPrincipal user: User, users: UserRepository): Any? = users.findById(user.id)

    // Plan 12 Task 8: write-by-id.
    @DeleteMapping("/orders/{id}") // expect-finding: kt.idor-candidate covers: Spring Data repositories
    fun delete(id: Long, repo: OrderRepository) = repo.deleteById(id)

    @DeleteMapping("/mine/{id}")
    fun deleteMine(id: Long, repo: OrderRepository, principal: java.security.Principal) {
        val o = repo.findById(id)
        if (o.owner != principal.name) throw SecurityException()
        repo.deleteById(id)
    }
}
