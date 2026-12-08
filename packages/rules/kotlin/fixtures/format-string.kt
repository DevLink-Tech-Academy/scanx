class FormatString {
    fun greet(request: javax.servlet.http.HttpServletRequest): String {
        val fmt = request.getParameter("fmt")
        return String.format(fmt, "world") // expect-finding: kt.format-string covers: String.format
    }

    // Hardened: a constant format, the input as an argument.
    fun greetSafe(request: javax.servlet.http.HttpServletRequest): String {
        return String.format("Hello %s", request.getParameter("name"))
    }

    // Depth: PrintStream.printf.
    fun print(request: javax.servlet.http.HttpServletRequest) {
        val fmt = request.getParameter("fmt")
        System.out.printf(fmt, "world") // expect-finding: kt.format-string covers: PrintStream.printf
    }

    // Hardened: a constant format.
    fun printSafe(request: javax.servlet.http.HttpServletRequest) {
        System.out.printf("Hello %s", request.getParameter("name"))
    }
}

// Depth phase 1: request data as the receiver of Kotlin's String.format extension.
class KtFormatExtension {
    fun greet(request: javax.servlet.http.HttpServletRequest): String {
        val fmt = request.getParameter("fmt")
        return fmt.format("world") // expect-finding: kt.format-string covers: Kotlin String.format extension
    }

    // Hardened: a constant receiver, the input as an argument.
    fun greetSafe(request: javax.servlet.http.HttpServletRequest): String {
        return "Hello %s".format(request.getParameter("name"))
    }

    // Hardened: a request-derived date formatted with a fixed formatter is not a format string.
    fun date(request: javax.servlet.http.HttpServletRequest): String {
        val day = LocalDate.parse(request.getParameter("day"))
        return day.format(DateTimeFormatter.ISO_DATE)
    }
}
