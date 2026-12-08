import javax.servlet.http.HttpServletResponse

class Xss {
    fun write(request: HttpServletRequest, response: HttpServletResponse) {
        val name = request.getParameter("name")
        response.getWriter().write("<h1>" + name + "</h1>") // expect-finding: kt.xss covers: Servlet API
    }

    suspend fun ktor(call: ApplicationCall) {
        val q = call.parameters["q"]
        call.respondText("<p>" + q + "</p>", ContentType.Text.Html) // expect-finding: kt.xss covers: Ktor
    }

    // Hardened: encoded.
    fun encoded(request: HttpServletRequest, response: HttpServletResponse) {
        response.getWriter().write(StringEscapeUtils.escapeHtml4(request.getParameter("name")))
    }
}

// Depth phase 2: Spring MVC handler returning request data as the response body.
class XssSpring {
    @ResponseBody
    fun greet(request: HttpServletRequest): String {
        val name = request.getParameter("name")
        return "<h1>Hello " + name + "</h1>" // expect-finding: kt.xss covers: Spring MVC
    }

    @GetMapping("/hello", produces = [MediaType.TEXT_HTML_VALUE])
    fun hello(@RequestParam name: String): String {
        return "<p>" + name + "</p>" // expect-finding: kt.xss covers: Spring MVC
    }

    // Hardened: encoded.
    @ResponseBody
    fun greetSafe(request: HttpServletRequest): String {
        val name = request.getParameter("name")
        return "<h1>Hello " + HtmlUtils.htmlEscape(name) + "</h1>"
    }

    // Hardened: JSON response (not rendered as HTML).
    @GetMapping("/hello.json", produces = [MediaType.APPLICATION_JSON_VALUE])
    fun helloJson(@RequestParam name: String): String {
        return name
    }

    // Hardened: an object body is serialized as JSON, not rendered as HTML.
    @ResponseBody
    fun greetJson(request: HttpServletRequest): Greeting {
        val name = request.getParameter("name")
        return Greeting(name)
    }

    // Not a handler: an ordinary function returning request data.
    fun helper(request: HttpServletRequest): String {
        val name = request.getParameter("name")
        return name
    }
}
