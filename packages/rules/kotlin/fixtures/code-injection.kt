class CodeInjection {
    fun run(request: javax.servlet.http.HttpServletRequest, engine: javax.script.ScriptEngine) {
        val expr = request.getParameter("expr")
        engine.eval(expr) // expect-finding: kt.code-injection covers: JSR-223 ScriptEngine
    }

    // Hardened: a constant script.
    fun runSafe(engine: javax.script.ScriptEngine) {
        engine.eval("1 + 1")
    }

    // Depth: Groovy.
    fun groovy(request: javax.servlet.http.HttpServletRequest) {
        GroovyShell().evaluate(request.getParameter("script")) // expect-finding: kt.code-injection covers: GroovyShell
    }

    // Hardened: a constant script.
    fun groovySafe() {
        GroovyShell().evaluate("1 + 1")
    }
}
