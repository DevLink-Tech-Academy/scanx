import org.springframework.http.ResponseCookie;
import org.springframework.security.config.http.SessionCreationPolicy;

// FP tuning C1: STATELESS, but the JWT travels in a cookie — the browser attaches it to
// cross-site requests, so disabling CSRF is still a finding.
class CookieJwtSecurity {
  SecurityFilterChain chain(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
    http.csrf(c -> c.disable()) // expect-finding: java.csrf-disabled
        .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
    return http.build();
  }
}

class AuthController {
  void login(javax.servlet.http.HttpServletResponse response, String jwt) {
    ResponseCookie cookie = ResponseCookie.from("access_token", jwt).httpOnly(true).secure(true).build();
    response.addHeader("Set-Cookie", cookie.toString());
  }
}

class JwtCookieFilter {
  String tokenFrom(javax.servlet.http.HttpServletRequest request) {
    for (javax.servlet.http.Cookie c : request.getCookies())
      if ("access_token".equals(c.getName())) return c.getValue();
    return null;
  }
}
