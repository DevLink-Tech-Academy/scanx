import javax.servlet.http.Cookie;

class InsecureCookie {
  Cookie make(String v) {
    Cookie c = new Cookie("sid", v);
    c.setSecure(false); // expect-finding: java.insecure-cookie  covers: Servlet Cookie
    c.setHttpOnly(false); // expect-finding: java.insecure-cookie
    return c;
  }
  // Hardened.
  Cookie makeSafe(String v) {
    Cookie c = new Cookie("sid", v);
    c.setSecure(true);
    c.setHttpOnly(true);
    return c;
  }
}

// Plan 12 Task 6: cookies created without HttpOnly (the servlet default is false).
class CookieDefaults {
  void write(javax.servlet.http.HttpServletResponse resp) {
    Cookie c = new Cookie("prefs", "dark"); // expect-finding: java.insecure-cookie
    resp.addCookie(c);
  }
  // Hardened: HttpOnly and Secure set.
  void safe(javax.servlet.http.HttpServletResponse resp) {
    Cookie c = new Cookie("sid", "v");
    c.setHttpOnly(true);
    c.setSecure(true);
    resp.addCookie(c);
  }
  // Deleting a cookie (max-age 0) is not a cookie anyone reads.
  void cleanup(javax.servlet.http.HttpServletResponse resp) {
    Cookie c = new Cookie("sid", "");
    c.setMaxAge(0);
    resp.addCookie(c);
  }
  // Clearing a cookie (empty value) is not a cookie anyone reads.
  void logout(javax.servlet.http.HttpServletResponse resp) {
    resp.addCookie(new Cookie("access_token", ""));
  }
}

// Depth: Spring ResponseCookie built without HttpOnly.
class SpringCookies {
  Object session(String v) {
    return ResponseCookie.from("sid", v).secure(true).build(); // expect-finding: java.insecure-cookie  covers: Spring ResponseCookie
  }
  // Hardened: HttpOnly set.
  Object sessionSafe(String v) {
    return ResponseCookie.from("sid", v).httpOnly(true).secure(true).build();
  }
}
