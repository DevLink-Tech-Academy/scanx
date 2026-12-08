// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.session-fixation, *.user-enumeration (adjudicates only entity-exposure)
@RestController
class Users(private val repo: UserRepository) {
    @GetMapping("/users") // expect-finding: kt.entity-exposure covers: Spring Data repositories
    fun list(): List<User> {
        return repo.findAll()
    }

    // Hardened: mapped to DTOs.
    @GetMapping("/users/summary")
    fun summary(): List<UserDto> {
        return repo.findAll().map { UserDto.from(it) }
    }
}
