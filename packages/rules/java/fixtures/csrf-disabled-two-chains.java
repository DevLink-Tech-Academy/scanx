import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;

// Review I4: STATELESS is a property of ONE filter chain. A second, session-backed form-login
// chain in the same file still needs CSRF protection.
class TwoChains {
  SecurityFilterChain api(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
    http.securityMatcher("/api/**")
        .csrf(AbstractHttpConfigurer::disable)
        .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
    return http.build();
  }

  SecurityFilterChain web(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
    http.csrf(c -> c.disable()) // expect-finding: java.csrf-disabled
        .formLogin(f -> f.loginPage("/login"));
    return http.build();
  }
}
