class ElInjection {
    fun spel(request: HttpServletRequest, parser: ExpressionParser) {
        val expr = request.getParameter("e")
        parser.parseExpression(expr).getValue() // expect-finding: kt.el-injection covers: Spring SpEL
    }

    // Hardened: constant expression.
    fun fixed(parser: ExpressionParser) {
        parser.parseExpression("1 + 1").getValue()
    }

    // Depth: OGNL and MVEL.
    fun ognl(request: HttpServletRequest, root: Any) {
        val expr = request.getParameter("e")
        Ognl.getValue(expr, root) // expect-finding: kt.el-injection covers: OGNL
    }

    fun mvel(request: HttpServletRequest) {
        val expr = request.getParameter("e")
        MVEL.eval(expr) // expect-finding: kt.el-injection covers: MVEL
    }

    // Hardened: constant expressions.
    fun fixedOthers(root: Any) {
        Ognl.getValue("name", root)
        MVEL.eval("1 + 1")
    }
}

// Depth phase 1: Jakarta EL.
class KtJakartaEl {
    fun processor(request: HttpServletRequest) {
        val expr = request.getParameter("e")
        val elp = ELProcessor()
        elp.eval(expr) // expect-finding: kt.el-injection covers: Jakarta EL
    }

    fun factory(request: HttpServletRequest, factory: ExpressionFactory, context: ELContext) {
        val expr = request.getParameter("e")
        factory.createValueExpression(context, "\${" + expr + "}", Any::class.java) // expect-finding: kt.el-injection covers: Jakarta EL
    }

    // Hardened: constant expressions; the request value is a bean, not code.
    fun fixed(request: HttpServletRequest, factory: ExpressionFactory, context: ELContext) {
        val elp = ELProcessor()
        elp.defineBean("user", request.getParameter("user"))
        elp.eval("user.name")
        factory.createValueExpression(context, "\${user.name}", Any::class.java)
    }
}
