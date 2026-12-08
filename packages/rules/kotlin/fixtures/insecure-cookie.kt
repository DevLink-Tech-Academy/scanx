import javax.servlet.http.Cookie

class InsecureCookie {
    fun make(v: String): Cookie {
        val c = Cookie("sid", v)
        c.secure = false // expect-finding: kt.insecure-cookie covers: Servlet Cookie
        c.setHttpOnly(false) // expect-finding: kt.insecure-cookie covers: Servlet Cookie
        return c
    }

    // Hardened.
    fun makeSafe(v: String): Cookie {
        val c = Cookie("sid", v)
        c.secure = true
        c.isHttpOnly = true
        return c
    }
}

// Plan 12 Task 6: cookies created without HttpOnly.
class CookieDefaults {
    fun write(resp: javax.servlet.http.HttpServletResponse) {
        val c = Cookie("prefs", "dark") // expect-finding: kt.insecure-cookie covers: Servlet Cookie
        resp.addCookie(c)
    }

    // Hardened.
    fun safe(resp: javax.servlet.http.HttpServletResponse) {
        val c = Cookie("sid", "v")
        c.isHttpOnly = true
        c.secure = true
        resp.addCookie(c)
    }
    // Deleting a cookie (max-age 0).
    fun cleanup(resp: javax.servlet.http.HttpServletResponse) {
        val c = Cookie("sid", "")
        c.maxAge = 0
        resp.addCookie(c)
    }
    // Clearing a cookie (empty value).
    fun logout(resp: javax.servlet.http.HttpServletResponse) {
        resp.addCookie(Cookie("access_token", ""))
    }
}

// Depth: Spring ResponseCookie.
class SpringCookies {
    fun make(): ResponseCookie {
        return ResponseCookie.from("sid", "v").httpOnly(true).secure(false).build() // expect-finding: kt.insecure-cookie covers: Spring ResponseCookie
    }

    // Hardened.
    fun makeSafe(): ResponseCookie {
        return ResponseCookie.from("sid", "v").httpOnly(true).secure(true).build()
    }
}

// Depth phase 4: Ktor response cookies.
class KtorCookies {
    suspend fun login(call: ApplicationCall, sid: String) {
        call.response.cookies.append(Cookie("sid", sid, secure = false, httpOnly = true)) // expect-finding: kt.insecure-cookie covers: Ktor
        call.response.cookies.append(Cookie("sid", sid, httpOnly = false, secure = true)) // expect-finding: kt.insecure-cookie covers: Ktor
        call.response.cookies.append("sid", sid, secure = false, httpOnly = true) // expect-finding: kt.insecure-cookie covers: Ktor
    }

    // Hardened.
    suspend fun loginSafe(call: ApplicationCall, sid: String) {
        call.response.cookies.append(Cookie("sid", sid, secure = true, httpOnly = true))
        call.response.cookies.append("sid", sid, secure = true, httpOnly = true)
    }
}
