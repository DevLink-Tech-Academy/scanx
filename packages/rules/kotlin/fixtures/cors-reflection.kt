class CorsReflection {
    fun cors(request: javax.servlet.http.HttpServletRequest, response: javax.servlet.http.HttpServletResponse) {
        val origin = request.getHeader("Origin")
        response.setHeader("Access-Control-Allow-Origin", origin) // expect-finding: kt.cors-reflection covers: Servlet API
    }

    // Hardened: an allow-listed constant.
    fun corsSafe(response: javax.servlet.http.HttpServletResponse) {
        response.setHeader("Access-Control-Allow-Origin", "https://app.example.com")
    }
}
