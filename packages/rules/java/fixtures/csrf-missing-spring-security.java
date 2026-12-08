// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration, *.mass-assignment (adjudicates only csrf-missing)
// Spring Security is configured: it enables CSRF protection by default (csrf-disabled covers turning it off).
import javax.servlet.http.HttpServletRequest;

@Configuration
class SecurityConfig {
  @Bean
  SecurityFilterChain chain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a.anyRequest().authenticated());
    return http.build();
  }
}

@RestController
class TransferController {
  @PostMapping("/transfer")
  public String transfer(HttpServletRequest request, String to) {
    Object user = request.getSession().getAttribute("user");
    return "ok";
  }
}
