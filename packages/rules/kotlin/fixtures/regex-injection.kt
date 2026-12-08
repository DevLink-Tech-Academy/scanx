class RegexInjection {
    fun search(request: javax.servlet.http.HttpServletRequest, text: String): Boolean {
        val q = request.getParameter("q")
        return Regex(q).containsMatchIn(text) // expect-finding: kt.regex-injection covers: kotlin.text.Regex
    }

    // Hardened: the input is escaped.
    fun searchSafe(request: javax.servlet.http.HttpServletRequest, text: String): Boolean {
        val q = Regex.escape(request.getParameter("q"))
        return Regex(q).containsMatchIn(text)
    }

    // Depth: java.util.regex.
    fun searchJava(request: javax.servlet.http.HttpServletRequest, text: String): Boolean {
        val q = request.getParameter("q")
        return Pattern.compile(q).matcher(text).find() // expect-finding: kt.regex-injection covers: java.util.regex.Pattern
    }

    // Hardened: quoted.
    fun searchJavaSafe(request: javax.servlet.http.HttpServletRequest, text: String): Boolean {
        val q = Pattern.quote(request.getParameter("q"))
        return Pattern.compile(q).matcher(text).find()
    }
}
