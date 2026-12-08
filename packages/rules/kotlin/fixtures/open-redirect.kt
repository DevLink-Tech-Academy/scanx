class OpenRedirect {
    fun servlet(request: HttpServletRequest, response: HttpServletResponse) {
        val next = request.getParameter("next")
        response.sendRedirect(next) // expect-finding: kt.open-redirect covers: Servlet API
    }

    // Hardened: constant target.
    fun fixed(response: HttpServletResponse) {
        response.sendRedirect("/home")
    }

    // Depth: Spring MVC RedirectView and Ktor.
    fun spring(request: HttpServletRequest): RedirectView {
        val next = request.getParameter("next")
        return RedirectView(next) // expect-finding: kt.open-redirect covers: Spring RedirectView
    }

    suspend fun ktor(call: ApplicationCall) {
        val next = call.parameters["next"]
        call.respondRedirect(next) // expect-finding: kt.open-redirect covers: Ktor
    }

    // Hardened: constant targets.
    fun springSafe(): RedirectView = RedirectView("/home")

    suspend fun ktorSafe(call: ApplicationCall) {
        call.respondRedirect("/home")
    }

    // Depth phase 2: Spring MVC "redirect:" view name built from request data.
    @GetMapping("/go")
    fun viewName(request: HttpServletRequest): String {
        val next = request.getParameter("next")
        return "redirect:" + next // expect-finding: kt.open-redirect covers: Spring MVC
    }

    fun modelAndView(request: HttpServletRequest): ModelAndView {
        val next = request.getParameter("next")
        return ModelAndView("redirect:" + next) // expect-finding: kt.open-redirect covers: Spring MVC
    }

    // Hardened: constant redirect view.
    @GetMapping("/home")
    fun viewNameSafe(request: HttpServletRequest): String {
        return "redirect:" + "/home"
    }

    // Not a redirect: another prefix concatenated with request data.
    fun label(request: HttpServletRequest): String {
        val next = request.getParameter("next")
        return "next:" + next
    }
}
