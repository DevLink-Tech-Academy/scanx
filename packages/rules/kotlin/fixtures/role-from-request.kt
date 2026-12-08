import javax.servlet.http.HttpServletRequest

class RoleFromRequest {
    fun promote(request: HttpServletRequest, a: Account) {
        a.role = request.getParameter("role") // expect-finding: kt.role-from-request covers: Servlet API
    }

    // Hardened.
    fun promoteSafe(request: HttpServletRequest, a: Account) {
        a.role = "member"
        a.nickname = request.getParameter("nick")
    }
}

class Account { var role: String = ""; var nickname: String = "" }
