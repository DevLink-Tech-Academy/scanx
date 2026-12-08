import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;

class CsrfDisabled {
  void legacy(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
    http.csrf().disable(); // expect-finding: java.csrf-disabled  covers: Spring Security
  }
  void lambda(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
    http.csrf(c -> c.disable()); // expect-finding: java.csrf-disabled
  }
  void ref(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
    http.csrf(AbstractHttpConfigurer::disable); // expect-finding: java.csrf-disabled
  }
  // Hardened: CSRF on, with a cookie token repository.
  void safe(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
    http.csrf(c -> c.csrfTokenRepository(repo()));
  }
  Object repo() { return null; }
  // Depth: Spring Security WebFlux.
  void reactive(org.springframework.security.config.web.server.ServerHttpSecurity http) {
    http.csrf(csrf -> csrf.disable()); // expect-finding: java.csrf-disabled  covers: Spring Security WebFlux
  }
}
