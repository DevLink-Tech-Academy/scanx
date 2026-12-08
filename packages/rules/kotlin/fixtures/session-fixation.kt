// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@RestController
class SessionFixation {
    @PostMapping("/login") // expect-finding: kt.session-fixation covers: Spring MVC
    fun login(request: javax.servlet.http.HttpServletRequest): String {
        request.getSession().setAttribute("user", request.getParameter("u"))
        return ""
    }

    @PostMapping("/signin")
    fun signin(request: javax.servlet.http.HttpServletRequest): String {
        request.changeSessionId()
        request.getSession().setAttribute("user", request.getParameter("u"))
        return ""
    }
}
