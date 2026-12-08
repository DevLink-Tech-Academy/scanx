class HeaderInjection {
    fun redirect(request: javax.servlet.http.HttpServletRequest, response: javax.servlet.http.HttpServletResponse) {
        val lang = request.getParameter("lang")
        response.setHeader("Content-Language", lang) // expect-finding: kt.header-injection covers: Servlet API
    }

    // Hardened: a constant value.
    fun redirectSafe(response: javax.servlet.http.HttpServletResponse) {
        response.setHeader("Content-Language", "en")
    }
}

// Depth phase 1: Ktor response headers.
class KtorHeaderInjection {
    suspend fun lang(call: ApplicationCall) {
        val lang = call.parameters["lang"]
        call.response.header("Content-Language", lang) // expect-finding: kt.header-injection covers: Ktor
        call.respondText("ok")
    }

    // Hardened: a constant value.
    suspend fun langSafe(call: ApplicationCall) {
        call.response.header("Content-Language", "en")
        call.respondText("ok")
    }
}
