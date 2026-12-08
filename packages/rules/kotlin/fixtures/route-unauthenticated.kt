// scanx-fixture-ignore: *.route-missing-authz, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@RestController
class Unauthenticated {
    @GetMapping("/admin/users") // expect-finding: kt.route-unauthenticated covers: Spring MVC
    fun users(): String = ""

    @GetMapping("/items")
    fun items(): String = ""
}
