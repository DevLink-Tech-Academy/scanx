import org.springframework.security.config.http.SessionCreationPolicy;

// Review I5: STATELESS, but the JWT is set in a cookie named "auth" (and an id token is
// written through a raw Set-Cookie header) — the browser sends both cross-site.
class AuthCookieSecurity {
  SecurityFilterChain chain(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
    http.csrf(c -> c.disable()) // expect-finding: java.csrf-disabled
        .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
    return http.build();
  }
}

class LoginController {
  void login(javax.servlet.http.HttpServletResponse response, String jwt) {
    javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("auth", jwt);
    c.setHttpOnly(true);
    c.setSecure(true);
    response.addCookie(c);
  }
}
