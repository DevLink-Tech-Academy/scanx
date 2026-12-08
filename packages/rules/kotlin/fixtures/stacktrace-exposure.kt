import javax.servlet.http.HttpServletResponse

class StackTrace {
    fun handle(response: HttpServletResponse, e: Exception) {
        val detail = e.stackTraceToString()
        response.writer.write(detail) // expect-finding: kt.stacktrace-exposure covers: Servlet API
    }

    // Hardened: generic message; detail only logged.
    fun handleSafe(response: HttpServletResponse, e: Exception, log: org.slf4j.Logger) {
        log.error("failure", e)
        response.writer.write("An error occurred")
    }

    // Depth: Ktor.
    suspend fun ktor(call: ApplicationCall, e: Exception) {
        val detail = e.stackTraceToString()
        call.respondText(detail) // expect-finding: kt.stacktrace-exposure covers: Ktor
    }

    // Hardened: generic message.
    suspend fun ktorSafe(call: ApplicationCall, e: Exception) {
        call.respondText("An error occurred")
    }
}

// Depth phase 2: Spring MVC @ExceptionHandler returning the trace as the body.
class StackTraceAdvice {
    @ExceptionHandler(Exception::class)
    fun handle(e: Exception): ResponseEntity<String> {
        return ResponseEntity(e.stackTraceToString(), HttpStatus.INTERNAL_SERVER_ERROR) // expect-finding: kt.stacktrace-exposure covers: Spring MVC
    }

    @ExceptionHandler
    fun handleText(e: IllegalStateException): String {
        val detail = e.stackTraceToString()
        return detail // expect-finding: kt.stacktrace-exposure covers: Spring MVC
    }

    // Hardened: generic message; detail only logged.
    @ExceptionHandler(RuntimeException::class)
    fun handleSafe(e: RuntimeException, log: org.slf4j.Logger): ResponseEntity<String> {
        log.error(e.stackTraceToString())
        return ResponseEntity("An error occurred", HttpStatus.INTERNAL_SERVER_ERROR)
    }

    // Not an exception handler: an internal helper returning the trace for a log line.
    fun traceOf(e: Exception): String {
        return e.stackTraceToString()
    }
}
