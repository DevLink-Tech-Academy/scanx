class HeaderReflection {
    fun link(request: javax.servlet.http.HttpServletRequest, response: javax.servlet.http.HttpServletResponse) {
        val host = request.getHeader("X-Forwarded-Host")
        response.sendRedirect("https://" + host + "/home") // expect-finding: kt.unkeyed-header-reflection expect-finding: kt.open-redirect covers: Servlet API
    }

    // Hardened.
    fun linkSafe(response: javax.servlet.http.HttpServletResponse, configuredHost: String) {
        response.sendRedirect("https://" + configuredHost + "/home")
    }
}
