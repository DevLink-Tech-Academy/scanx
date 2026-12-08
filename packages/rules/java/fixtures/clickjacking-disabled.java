class ClickjackingDisabled {
  void legacy(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
    http.headers().frameOptions().disable(); // expect-finding: java.clickjacking-disabled  covers: Spring Security
  }
  void lambda(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
    http.headers(h -> h.frameOptions(f -> f.disable())); // expect-finding: java.clickjacking-disabled
  }
  // Hardened: same-origin framing only.
  void safe(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
    http.headers().frameOptions().sameOrigin();
  }
}
