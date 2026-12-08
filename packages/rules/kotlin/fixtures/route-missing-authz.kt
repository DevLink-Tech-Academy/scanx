// scanx-fixture-ignore: *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@RestController
class MissingAuthz {
    @PostMapping("/transfer") // expect-finding: kt.route-missing-authz covers: Spring MVC
    fun transfer(): String = ""

    @PostMapping("/account/delete")
    @PreAuthorize("hasRole('USER')")
    fun delete(): String = ""
}
