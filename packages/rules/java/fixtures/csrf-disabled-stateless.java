import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;

// FP tuning C1: a STATELESS API that authenticates every request with a bearer token in the
// Authorization header has no ambient session cookie for a cross-site request to ride, so
// disabling CSRF is not a finding (nothing in this project carries a token in a cookie).
class StatelessApiSecurity {
  SecurityFilterChain chain(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
    http
        .csrf(AbstractHttpConfigurer::disable)
        .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
    return http.build();
  }
}

class ActiveOrgController {
  // A non-credential cookie does not make the API cookie-authenticated.
  void select(javax.servlet.http.HttpServletResponse response, String orgId) {
    javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("active_org", orgId);
    c.setHttpOnly(true);
    c.setSecure(true);
    response.addCookie(c);
  }
}
