// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@RestController
class RateLimit {
    @PostMapping("/login") // expect-finding: kt.rate-limit-missing covers: Spring MVC
    fun login(): String = ""

    @PostMapping("/reset")
    @RateLimiter(name = "login")
    fun reset(): String = ""
}
