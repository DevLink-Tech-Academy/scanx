// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate (adjudicates only its own route rule)
@RestController
class Login {
    @PostMapping("/login") // expect-finding: kt.user-enumeration covers: Spring MVC
    fun login(user: String?): String = if (user == null) "User not found" else "Wrong password"

    @PostMapping("/signin")
    fun signin(user: String?): String = "Invalid username or password"
}
